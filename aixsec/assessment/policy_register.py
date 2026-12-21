"""Policy checks: one policy-first assessment of the AI policy definitions a report can answer for.

Each row is one policy definition: whether it exists, which assignments carry it, how far each assignment reaches
across the assessed subscriptions, AI resources and model deployments, the effect that actually applies to each
target, what Azure Policy reported about compliance, and what is missing. An effect is claimed for a target only
where every read that could remove or change it completed; compliance records never stand in for assignments; and a
missing assignment is claimed only when the saved reads prove it.
"""

from __future__ import annotations

import hashlib
import re
from typing import Any

from ..inventory import AI_PRIMARY_TYPES
from .policy import (
    ENABLEMENT_CONTROLS,
    POLICY_CHECK_BY_ID,
    POLICY_CHECKS,
    POLICY_GUARDRAILS,
    POLICY_IDS,
    POLICY_SERVICES,
    REFERENCES,
    SUBSCRIPTION_TYPE,
    WORKSPACE_TYPE,
    _policy_exemptions_incomplete,
    _policy_gap_applies_to_subscription,
    _resource_id_type,
    _state_relevant_to_trace,
    POTENTIAL,
    effect_at_location,
    model_restriction,
    rule_applicability,
)

SERVICE_TYPES = {
    "ai-services": ["microsoft.cognitiveservices/accounts"],
    "search": ["microsoft.search/searchservices"],
    "ml": ["microsoft.machinelearningservices/workspaces"],
}
NAMESPACE_SERVICE = {
    "microsoft.cognitiveservices": "ai-services",
    "microsoft.search": "search",
    "microsoft.machinelearningservices": "ml",
}
DEPLOYMENT_TYPE = "microsoft.cognitiveservices/accounts/deployments"
MODEL_SEMANTICS = {
    POLICY_IDS["model_eligibility"]: "model-eligibility",
    POLICY_IDS["approved_models"]: "approved-models",
}
GUARDRAIL_ORDER = list(POLICY_GUARDRAILS)
# The strongest applicable effect decides what happens to a target; a weaker assignment never cancels a stronger one.
EFFECT_RANK = {
    "deny": 6,
    "denyaction": 5,
    "modify": 4,
    "deployifnotexists": 4,
    "append": 4,
    "audit": 3,
    "auditifnotexists": 3,
    "manual": 2,
    "unrestricted": 1,
    "unenrolled": 1,
    "donotenforce": 1,
    "disabled": 0,
}
EFFECT_LABEL = {
    "deny": "Deny",
    "denyaction": "DenyAction",
    "modify": "Modify",
    "deployifnotexists": "DeployIfNotExists",
    "append": "Append",
    "audit": "Audit",
    "auditifnotexists": "AuditIfNotExists",
    "manual": "Manual",
    "unrestricted": "Assigned, restricts nothing",
    "unenrolled": "Not enforced (not enrolled)",
    "donotenforce": "Not enforced (DoNotEnforce)",
    "disabled": "Disabled",
}
EFFECT_MEANING = {
    "deny": "blocks non-compliant creates and updates; existing resources aren't changed",
    "denyaction": "blocks the named action",
    "modify": "changes the setting on create or update; existing resources need a remediation task",
    "deployifnotexists": "deploys the missing setting after create or update; existing resources need a remediation task",
    "append": "adds the setting on create or update",
    "audit": "reports non-compliance only; doesn't block or fix",
    "auditifnotexists": "reports non-compliance only; doesn't block or fix",
    "manual": "needs a manual attestation",
    "unrestricted": "its parameters allow everything, so it restricts nothing",
    "unenrolled": "evaluates compliance, but its Enroll-mode assignment applies the effect only to enrolled resources",
    "donotenforce": "evaluates compliance but doesn't apply the effect",
    "disabled": "isn't evaluated",
}
WHY = {
    "network": "A reachable public endpoint lets anyone on the internet try the service's data plane with a leaked key or token.",
    "local-auth": "Keys are shared secrets: they bypass Microsoft Entra Conditional Access and don't say who made a call.",
    "cmk": "A customer-managed key lets you control, rotate and revoke access to data at rest.",
    "private-link": "Private endpoints keep traffic to the service on your network instead of the internet.",
    "managed-identity": "A managed identity removes stored credentials from the service's own calls.",
    "diagnostics": "Without resource logs there's no record to investigate misuse of the service.",
    "model": "Unapproved or preview models can bypass your model risk review.",
    "capacity": "Unbounded capacity commitments can create unplanned spend.",
    "defender-plan": "Without the Defender for Cloud plan, Microsoft doesn't raise its alerts or posture findings for this subscription's AI resources.",
    "sentinel": "Logs in a workspace that isn't onboarded to Microsoft Sentinel aren't covered by its analytics rules, incidents or hunting.",
    "other": "Your organization's rule governs this AI resource type.",
}
# Why each enablement control matters, more exactly than its guardrail can say.
ENABLEMENT_WHY = {
    "defender-ai": (
        "Defender for AI Services raises threat alerts for AI workloads, such as jailbreak attempts, sensitive data "
        "exposure and credential misuse; without it, those attacks aren't detected by Defender for Cloud."
    ),
    "defender-cspm": (
        "Defender CSPM adds AI security posture management and attack path analysis; without it, risky AI "
        "configurations and the paths to them aren't surfaced."
    ),
    "defender-plans": "Defender for AI Services provides threat alerts; Defender CSPM adds AI posture and attack path analysis.",
    "sentinel": (
        "AI resource logs sent to a workspace that isn't onboarded to Microsoft Sentinel aren't covered by its analytics "
        "rules, incidents or hunting."
    ),
}
WHO = "Azure Policy owner (Resource Policy Contributor or Owner at the assignment scope)"
RESULT_LABEL = {
    "PARTIAL": "Partly covered",
    "EXCLUDED": "Excluded",
    "EXEMPT": "Exempt",
    "OUT_OF_ROLLOUT": "Outside its selectors",
    "RULE_OUT": "Not selected by its rule",
    "NOT_APPLIED": "Not applied",
    "UNVERIFIED": "Not verified",
}
HINT_ACTION = {
    "exemptions": "Grant Microsoft.Authorization/policyExemptions/read on the subscriptions named under What's missing, then run AIxSec again.",
    "assignments": "Grant Microsoft.Authorization/policyAssignments/read at the scopes named under What's missing, then run AIxSec again.",
    "descendants": "Run AIxSec again: this report didn't list assignments made on resource groups and resources.",
    "saved": "Run AIxSec again: this saved report kept only the assignments linked to a scenario finding.",
    "definition": "Grant Microsoft.Authorization/policyDefinitions/read where the assignment's definition is stored, then run AIxSec again.",
    "enrollments": "Grant Microsoft.Authorization/policyEnrollments/read and policyAssignments/read on the subscriptions named under What's missing, then run AIxSec again.",
    "mode": "Open the assignment in the Azure portal and confirm its enforcement mode.",
    "ancestry": "Grant read on the management groups above the subscription (Microsoft.Management/managementGroups/read), then run AIxSec again.",
    "selectors": "Open the assignment or exemption in the Azure portal and confirm which resources its resource selectors include.",
    "rule": "Open the definition and assignment in the Azure portal and confirm which resources the rule selects with its parameters.",
    "parameters": "Open the assignment in the Azure portal and confirm the parameter values named under What's missing.",
    "version": "Open the assignment in the Azure portal and confirm which definition version it uses.",
    "override": "Open the assignment in the Azure portal and confirm the effect its overrides set for these resources.",
    "deployments": "Grant Microsoft.CognitiveServices/accounts/deployments/read on the accounts named, then run AIxSec again.",
    "deployments-retry": "Run AIxSec again so the model deployment lists named under What's missing are read in full.",
    "inventory": "Grant Reader on the subscriptions named under What's missing, so Azure Resource Graph can list their AI resources, then run AIxSec again.",
    "inventory-retry": "Run AIxSec again so the AI resource inventory for the subscriptions named under What's missing is read in full.",
}
# Guardrails that exist to stop a misconfiguration from being created. Where the definition itself offers Deny, an
# assignment that only reports (Audit, AuditIfNotExists, Manual) leaves that purpose unmet. Customer-managed keys,
# logging and other rules aren't in this set: whether they must block is the organization's baseline decision.
PREVENTIVE_GUARDRAILS = {"network", "private-link", "local-auth", "managed-identity", "model", "capacity"}
# The bands the policy list is grouped in; related guardrails share one control family.
POLICY_FAMILIES = {
    "network": "Network access & private connectivity",
    "identity": "Authentication & identity",
    "encryption": "Encryption & customer-managed keys",
    "logging": "Diagnostic logging & monitoring",
    "threat": "Threat protection & security monitoring",
    "models": "Model deployment & capacity governance",
    "other": "Other AI policy rules",
}
GUARDRAIL_FAMILY = {
    "network": "network",
    "private-link": "network",
    "local-auth": "identity",
    "managed-identity": "identity",
    "cmk": "encryption",
    "diagnostics": "logging",
    "defender-plan": "threat",
    "sentinel": "threat",
    "model": "models",
    "capacity": "models",
    "other": "other",
}
GAP_KINDS = {"enforcement": "Enforcement", "coverage": "Coverage", "compliance": "Compliance"}


def _lower(value: Any) -> str:
    return str(value or "").strip().rstrip("/").lower()


def _last(value: Any) -> str:
    return str(value or "").strip().rstrip("/").rsplit("/", 1)[-1]


def _line(text: str, label: str = "", ident: str = "", id_label: str = "") -> dict[str, str]:
    line = {"text": text}
    if label:
        line["label"] = label
    if ident:
        line["id"] = ident
        line["id_label"] = id_label or "ID"
    return line


def _service_of_type(resource_type: str) -> str | None:
    namespace = resource_type.split("/", 1)[0].removesuffix(".data")
    return NAMESPACE_SERVICE.get(namespace)


def _inventory_type(resource_type: str) -> str:
    namespace, _, rest = resource_type.strip().lower().partition("/")
    return namespace.removesuffix(".data") + ("/" + rest if rest else "")


def _plural(count: int, word: str) -> str:
    return f"{count} {word}" + ("" if count == 1 else "s")


def _names(items: list[str], limit: int = 4) -> str:
    items = list(dict.fromkeys(items))
    shown = ", ".join(items[:limit])
    return shown + (f" and {len(items) - limit} more" if len(items) > limit else "")


class _Context:
    def __init__(self, payload: dict[str, Any], evidence: dict[str, Any] | None) -> None:
        self.payload = payload
        self.full = evidence is not None
        meta = payload.get("metadata") or {}
        resolved = payload.get("resolved_scope_names")
        self.names = {
            _lower(key): value
            for key, value in (resolved if resolved is not None else meta.get("scope_names") or {}).items()
            if isinstance(value, str) and value.strip()
        }
        self.subscriptions = []
        self.chains: dict[str, list[str] | None] = {}
        for item in payload.get("subscriptions") or []:
            sid = _lower(item.get("subscriptionId"))
            if not sid:
                continue
            label = self.names.get("/subscriptions/" + sid)
            if not label and not item.get("name_note"):
                label = item.get("displayName")
            self.subscriptions.append({"id": sid, "name": label or sid})
            chain = item.get("managementGroupAncestorsChain")
            self.chains[sid] = (
                [_lower(entry.get("name") or entry.get("id")).rsplit("/", 1)[-1] for entry in chain if isinstance(entry, dict)]
                if isinstance(chain, list) and chain
                else None
            )
            for entry in (chain or []) if resolved is None else ():
                if isinstance(entry, dict) and entry.get("name") and entry.get("displayName"):
                    self.names.setdefault(
                        "/providers/microsoft.management/managementgroups/" + _lower(entry["name"]),
                        entry["displayName"],
                    )
        self.sub_ids = {item["id"] for item in self.subscriptions}
        self.sub_names = {item["id"]: item["name"] for item in self.subscriptions}
        for item in self.subscriptions:
            self.names.setdefault("/subscriptions/" + item["id"], item["name"])
        self.inventory = [
            item
            for item in payload.get("inventory") or []
            if isinstance(item, dict) and item.get("id")
            and _lower(item.get("subscription_id") or _sub_of(item.get("id"))) in self.sub_ids
        ]
        self.by_id = {_lower(item["id"]): item for item in self.inventory}
        for item in self.inventory:
            if item.get("name"):
                self.names.setdefault(_lower(item["id"]), item["name"])
        deployments = (evidence or {}).get("deployments")
        self.deployments = deployments if isinstance(deployments, dict) else None
        self.sources = [item for item in payload.get("sources") or [] if isinstance(item, dict)]
        self.gaps = [item for item in payload.get("coverage_gaps") or [] if isinstance(item, dict)]
        self._exemption_gaps: dict[str, bool] = {}
        # What the Defender plan and Sentinel checks are judged on; None in a report saved before they were kept.
        enablement = (evidence or {}).get("enablement")
        self.enablement = enablement if isinstance(enablement, dict) else None
        for item in (self.enablement or {}).get("workspaces") or []:
            if isinstance(item, dict) and item.get("id") and item.get("name"):
                self.names.setdefault(_lower(item["id"]), item["name"])

    def enrollments_read(self, sid: str) -> bool:
        return any(
            _lower(item.get("component")) == "azure policy enrollments"
            and _lower(item.get("scope")) == "/subscriptions/" + sid
            and item.get("complete") is True
            for item in self.sources
        )

    def scope_name(self, scope: Any) -> str:
        if scope == "/":
            return "Tenant root"
        key = _lower(scope)
        if not key:
            return "Unknown scope"
        if key in self.names:
            kind = _scope_kind(key)
            return f"{self.names[key]} ({kind})" if kind else self.names[key]
        sid = _sub_of(key)
        if sid and key == "/subscriptions/" + sid:
            return f"{self.sub_names[sid]} (subscription)" if sid in self.sub_names else f"Subscription {sid}"
        kind = _scope_kind(key)
        return f"{_last(scope)} ({kind})" if kind else _last(scope)

    def exemptions_incomplete(self, sid: str) -> bool:
        if sid not in self._exemption_gaps:
            self._exemption_gaps[sid] = _policy_exemptions_incomplete(self.payload, sid)
        return self._exemption_gaps[sid]

    def assignments_read(self, sid: str) -> bool:
        """A completed assignment list at the subscription, which includes the assignments it inherits from above."""
        return any(
            _lower(item.get("component")) == "azure policy assignments"
            and _lower(item.get("scope")) == "/subscriptions/" + sid
            and item.get("complete") is True
            for item in self.sources
        )

    def assignments_complete(self, sid: str, resource_id: str | None = None) -> bool:
        if not self.assignments_read(sid):
            return False
        for gap in self.gaps:
            if _lower(gap.get("component")) != "azure policy assignments":
                continue
            scope = _lower(gap.get("scope"))
            if resource_id and scope.startswith("/subscriptions/" + sid + "/") and (
                _lower(resource_id) == scope or _lower(resource_id).startswith(scope + "/")
            ):
                return False
            if _policy_gap_applies_to_subscription(self.payload, scope, sid):
                return False
        return True

    def descendants_listed(self, sid: str) -> bool:
        return any(
            _lower(item.get("component")) == "azure policy assignments"
            and _lower(item.get("scope")) == "/subscriptions/" + sid
            and item.get("complete") is True
            and "filter=atscope" not in str(item.get("url") or "").lower()
            for item in self.sources
        )

    def definition_read(self, definition_id: str) -> str | None:
        status = None
        for item in self.sources:
            if _lower(item.get("component")) != "azure policy definitions" or _lower(item.get("scope")) != definition_id:
                continue
            if item.get("complete") is True:
                return "FOUND" if int(item.get("item_count") or 0) > 0 else "NOT_FOUND"
            status = "UNREADABLE"
        return status

    def _read(self, component: str, covers: Any) -> tuple[str, str]:
        """How completely one listing was read for one scope: complete, partial, denied, incomplete or unknown.

        Only a recorded, completed read with no gap counts as complete; silence is unknown. A listing that kept items
        before a later page failed is partial; one refused with 401 or 403 before any page is denied.
        """
        sources = [item for item in self.sources if _lower(item.get("component")) == component and covers(_lower(item.get("scope")))]
        gaps = [item for item in self.gaps if _lower(item.get("component")) == component and covers(_lower(item.get("scope")))]
        if not sources and not gaps:
            return "unknown", "isn't recorded in this report"
        failed = [item for item in sources if item.get("complete") is not True]
        if sources and not failed and not gaps:
            return "complete", ""
        kept = sum(item["item_count"] for item in failed if isinstance(item.get("item_count"), int) and item["item_count"] > 0)
        status = next((gap["http_status"] for gap in gaps if isinstance(gap.get("http_status"), int)), None)
        if kept:
            return "partial", f"stopped partway, after {_plural(kept, 'item')}"
        if status in (401, 403):
            return "denied", f"was refused (HTTP {status}), so the account running the scan couldn't list them"
        return "incomplete", "didn't complete" + (f" (HTTP {status})" if status else "")

    def inventory_read(self, sid: str) -> tuple[str, str]:
        """The AI resource inventory for one subscription; Resource Graph reads batch several subscriptions per scope."""
        return self._read("ai resource inventory", lambda scope: sid in {part.strip() for part in scope.split(",")})

    def deployments_read(self, account_id: str) -> tuple[str, str]:
        return self._read("ai model deployments", lambda scope: scope == _lower(account_id))


def _scope_kind(scope: str) -> str:
    if "/providers/microsoft.management/managementgroups/" in scope:
        return "management group"
    parts = scope.strip("/").split("/")
    if len(parts) == 2 and parts[0] == "subscriptions":
        return "subscription"
    if len(parts) == 4 and parts[2] == "resourcegroups":
        return "resource group"
    if "/providers/" in scope:
        return "resource"
    return ""


def _sub_of(scope: Any) -> str:
    parts = _lower(scope).split("/")
    return parts[2] if len(parts) > 2 and parts[1] == "subscriptions" else ""


def _within(inner: str, outer: str) -> bool:
    inner, outer = _lower(inner), _lower(outer)
    return bool(outer) and (inner == outer or inner.startswith(outer + "/"))


def _contains(ctx: _Context, scope: Any, target: str, sid: str, observed: set[str]) -> bool | None:
    """Whether an assignment, exclusion or exemption scope contains a target; None when ancestry is unknown."""
    if scope == "/":
        return True
    scope = _lower(scope)
    if not scope:
        return None
    if "/providers/microsoft.management/managementgroups/" in scope:
        if sid in observed:
            return True
        chain = ctx.chains.get(sid)
        if chain is None:
            return None
        return scope.rsplit("/", 1)[-1] in chain
    return _within(target, scope)


def _active_exemptions(trace: dict[str, Any]) -> list[dict[str, Any]]:
    """Unexpired exemptions of this assignment that name this member; reference IDs compared without case."""
    reference = str(trace.get("policy_definition_reference_id") or "").casefold()
    result = []
    for item in trace.get("exemptions") or []:
        if not isinstance(item, dict) or item.get("expired"):
            continue
        references = {str(ref).casefold() for ref in item.get("reference_ids") or []}
        applies = (not references or reference in references) if "reference_ids" in item else bool(item.get("applies_to_member"))
        if applies:
            result.append(item)
    return result


def _selector_group(group: dict[str, Any], resource: dict[str, Any]) -> bool | None:
    """One resource selector: the resource must meet every selector in it."""
    results = []
    for selector in group.get("selectors") or []:
        if not isinstance(selector, dict):
            return None
        kind = _lower(selector.get("kind"))
        inside = [str(item).strip().lower().replace(" ", "") for item in selector.get("in") or []]
        outside = [str(item).strip().lower().replace(" ", "") for item in selector.get("notIn") or []]
        if kind == "resourcewithoutlocation":
            # It selects subscription-level resources without a location: a subscription itself is one, anything in a
            # resource group isn't; for any other resource it can't be told.
            resource_id = _lower(resource.get("id"))
            if re.fullmatch(r"/subscriptions/[^/]+", resource_id):
                subscription_level = True
            elif "/resourcegroups/" in resource_id:
                subscription_level = False
            else:
                return None
            if inside == ["subscriptionlevelresources"]:
                results.append(subscription_level)
            elif outside == ["subscriptionlevelresources"]:
                results.append(not subscription_level)
            else:
                return None
            continue
        value = {
            "resourcelocation": resource.get("location"),
            "resourcetype": resource.get("type"),
        }.get(kind)
        if value is None or not str(value).strip():
            return None
        value = str(value).strip().lower().replace(" ", "")
        if kind == "resourcetype":
            value = _inventory_type(value)
            inside = [_inventory_type(item) for item in inside]
            outside = [_inventory_type(item) for item in outside]
        if inside:
            results.append(value in inside)
        elif outside:
            results.append(value not in outside)
        else:
            return None
    return False if False in results else (None if None in results else True)


def _selectors_match(groups: list[Any], resource: dict[str, Any]) -> bool | None:
    """Resource selectors: a resource is in when it meets any one selector (all of that selector's conditions)."""
    if not groups:
        return True
    results = []
    for group in groups:
        if not isinstance(group, dict):
            return None
        results.append(_selector_group(group, resource))
    return True if True in results else (None if None in results else False)


def _selector_text(groups: list[Any]) -> str:
    parts = []
    for group in groups or []:
        terms = []
        for selector in (group or {}).get("selectors") or []:
            values = selector.get("in") or selector.get("notIn") or []
            verb = "in" if selector.get("in") else "not in"
            terms.append(f"{selector.get('kind')} {verb} {', '.join(str(v) for v in values)}")
        parts.append(" and ".join(terms) or "any resource")
    return " or ".join(f"({part})" if len(parts) > 1 else part for part in parts)


def _assignment_ref(ctx: _Context, trace: dict[str, Any]) -> str:
    name = trace.get("assignment_display_name") or trace.get("assignment_name") or _last(trace.get("assignment_id"))
    return f"{name} at {ctx.scope_name(trace.get('assignment_scope'))}"


def _effect_class(trace: dict[str, Any], resource: dict[str, Any] | None) -> tuple[str, str | None]:
    """The effect an assignment applies: a known effect, DoNotEnforce, mode:<other mode>, or unknown with why.

    An effect that overrides set by location is settled for a resource whose location is known.
    """
    mode = _lower(trace.get("enforcement_mode") or "default")
    effect = _lower(trace.get("effect"))
    if trace.get("semantics") == "unreadable" or effect in {"", "unreadable"}:
        return "unknown", "its definition couldn't be read, so its effect isn't known"
    if effect == "unresolved":
        return "unknown", "its effect parameter couldn't be resolved"
    if effect == "scoped":
        if resource is None:
            return "unknown", "its overrides set a different effect for some locations"
        resolved, why = effect_at_location(trace, resource.get("location"))
        if resolved is None:
            return "unknown", why
        effect = _lower(resolved)
    if mode not in {"default", "donotenforce", "enroll"}:
        return "mode:" + mode, None
    if effect not in EFFECT_RANK or effect in {"unrestricted", "unenrolled", "donotenforce"}:
        return "unknown", f"its effect {trace.get('effect')} isn't one AIxSec recognizes"
    if mode == "donotenforce" and effect != "disabled":
        return "donotenforce", None
    return effect, None


def _unresolved_parameters(trace: dict[str, Any]) -> list[str]:
    names = set((trace.get("parameters") or {}).get("__unresolved_parameters") or [])
    if trace.get("effect_parameter_overridden_globally"):
        names.discard(trace.get("effect_parameter_name"))
    return sorted(str(item) for item in names)


def _validity(ctx: _Context, trace: dict[str, Any], sid: str, model_sem: str | None, resource: dict[str, Any] | None) -> tuple[str | None, str | None, str | None]:
    """The effect this assignment can be shown to apply, or None with why and the read that would settle it."""
    who = _assignment_ref(ctx, trace)
    effect, why = _effect_class(trace, resource)
    if effect == "unknown":
        hint = "definition" if "couldn't be read" in str(why) else (
            "version" if "definition version" in str(why) else ("override" if "override" in str(why) else "parameters")
        )
        return None, f"{who}: {why}", hint
    if effect.startswith("mode:"):
        return None, f"{who} uses enforcement mode {trace.get('enforcement_mode')}, which AIxSec can't interpret", "mode"
    consistent = trace.get("definition_version_consistent")
    if _lower(trace.get("effect")) == "scoped" and "base_definition_version_consistent" in trace:
        consistent = trace.get("base_definition_version_consistent")
    if consistent is False:
        return None, f"{who}: the definition version it uses doesn't match the version AIxSec read", "version"
    unresolved = _unresolved_parameters(trace)
    if unresolved:
        return None, f"{who}: parameters {', '.join(unresolved)} couldn't be resolved", "parameters"
    note = None
    if model_sem and effect in {"deny", "audit"}:
        if trace.get("semantics") != model_sem:
            return None, (
                f"{who}: AIxSec can't interpret version {trace.get('definition_version') or 'unresolved'} of this model "
                "policy, so what its parameters allow isn't known"
            ), "version"
        restriction, summary = model_restriction(trace, model_sem)
        if restriction == "uncertain":
            return None, f"{who}: {summary}", "parameters"
        if restriction == "nonrestrictive":
            return "unrestricted", summary, None
        note = summary
    if (effect not in {"disabled", "donotenforce"} or (resource or {}).get("target_level")) and ctx.exemptions_incomplete(sid):
        return None, (
            f"{who}: exemptions for {ctx.sub_names.get(sid, sid)} weren't read completely, so an exemption could remove it"
        ), "exemptions"
    return effect, note, None


def _enrollment_reach(ctx: _Context, trace: dict[str, Any], target: str, sid: str, resource: dict[str, Any] | None, effect: str, note: str | None, carve: list[dict[str, Any]], base: dict[str, Any], applicability: str) -> list[dict[str, Any]]:
    """Where an Enroll-mode assignment applies its effect: only on resources its current enrollments add.

    Resources it reaches but doesn't enroll are evaluated without enforcement. An enrollment made for an earlier
    instance of the assignment (deleted and recreated since) doesn't count.
    """
    who = base["who"]
    if "enrollments" not in trace:
        return [{**base, "reach": "unknown", "hint": "enrollments", "why": f"{who} is in Enroll mode, so it enforces only on enrolled resources, and this report didn't read enrollments"}]
    if not ctx.enrollments_read(sid):
        return [{**base, "reach": "unknown", "hint": "enrollments", "why": f"{who} is in Enroll mode, and enrollment reads for {ctx.sub_names.get(sid, sid)} didn't complete"}]
    whole = False
    parts: list[dict[str, Any]] = []
    unknown: list[str] = []
    for enrollment in trace.get("enrollments") or []:
        if enrollment.get("instance_match") is False:
            continue
        scope = enrollment.get("scope")
        label = f"enrollment {enrollment.get('name') or _last(enrollment.get('id'))} at {ctx.scope_name(scope)}"
        observed = {_sub_of(item) for item in enrollment.get("observed_at_scopes") or []}
        selectors = enrollment.get("resource_selectors") or []
        inside = _contains(ctx, scope, target, sid, observed)
        stale_unknown = enrollment.get("instance_match") is None
        if inside is None:
            unknown.append(f"{who}: whether its {label} contains this target isn't known")
            continue
        if resource is None:
            if inside and not selectors:
                if stale_unknown:
                    unknown.append(f"{who}: its {label} couldn't be tied to the assignment's current instance")
                else:
                    whole = True
            elif inside or _within(_lower(scope), target):
                where = (
                    f"resources matching {_selector_text(selectors)}"
                    + ("" if inside else f" in {ctx.scope_name(scope)}")
                ) if selectors else None
                parts.append({
                    **base,
                    "reach": "part",
                    "part": _lower(target) if inside else _lower(scope),
                    "part_text": where,
                    "effect": None if stale_unknown else effect,
                    "why": f"{who}: its {label} couldn't be tied to the assignment's current instance" if stale_unknown else None,
                    "note": note,
                    "limited": bool(selectors or carve),
                    "via": label,
                    "applicability": applicability,
                })
            continue
        if not inside:
            continue
        matched = _selectors_match(selectors, resource) if selectors else True
        if matched is None:
            unknown.append(f"{who}: its {label} uses resource selectors ({_selector_text(selectors)}) that can't be evaluated for this resource")
        elif matched and stale_unknown:
            unknown.append(f"{who}: its {label} couldn't be tied to the assignment's current instance")
        elif matched:
            whole = True
    if whole:
        return [{**base, "reach": "applies", "effect": effect, "note": note, "carve": carve, "applicability": applicability, "enrolled": True}]
    if unknown and resource is not None:
        return [{**base, "reach": "unknown", "hint": "enrollments", "why": "; ".join(unknown)}]
    results = [{**base, "reach": "applies", "effect": "unenrolled", "note": None, "carve": carve, "applicability": applicability}]
    results += parts
    results += [{**base, "reach": "unknown", "hint": "enrollments", "why": why} for why in unknown]
    return results


def _rule_parameters(rule_if: Any, parameters: dict[str, Any]) -> str:
    names = sorted(set(re.findall(r"parameters\('([^']+)'\)", str(rule_if))))
    shown = [f"{name} = {parameters[name]}" for name in names if name in parameters]
    return "; ".join(shown)


def _rank(item: dict[str, Any]) -> int:
    return EFFECT_RANK.get(item.get("effect") or "", -1)


def _rule_effect(trace: dict[str, Any], resource: dict[str, Any] | None) -> str:
    """The effect that decides how the rule's applicability is read; DoNotEnforce keeps the underlying effect."""
    effect = _lower(trace.get("effect"))
    if effect == "scoped" and resource is not None:
        resolved, _ = effect_at_location(trace, resource.get("location"))
        effect = _lower(resolved) if resolved else effect
    return effect


def _part_removals(ctx: _Context, trace: dict[str, Any], scope: str, sid: str, who: str, base: dict[str, Any]) -> tuple[dict[str, Any] | None, list[dict[str, Any]]]:
    """For an assignment below the subscription: whether its own exclusions or exemptions take in its whole scope.

    Returns the excluded, exempt or unknown result when nothing of its scope is left for it to apply to (other
    assignments are judged on their own); otherwise None and the narrower carve-outs left inside its scope.
    """
    inside: list[dict[str, Any]] = []
    for item in trace.get("not_scopes") or []:
        covers = _contains(ctx, item, scope, sid, set())
        if covers is None:
            return {**base, "reach": "unknown", "hint": "ancestry", "why": f"{who} excludes {ctx.scope_name(item)}; whether that contains its whole scope isn't known"}, inside
        if covers:
            return {**base, "reach": "excluded", "part": scope, "at": item, "why": f"Excluded from {who} across its whole scope by its notScope {ctx.scope_name(item)}"}, inside
        if _within(item, scope):
            inside.append({"kind": "notscope", "scope": _lower(item), "text": f"its notScope {ctx.scope_name(item)}"})
    for exemption in _active_exemptions(trace):
        at = exemption.get("scope")
        category = exemption.get("category") or "Exemption"
        selectors = exemption.get("resource_selectors") or []
        label = f"{category} exemption {_last(exemption.get('id')) or ''} at {ctx.scope_name(at)}".replace("  ", " ")
        covers = _contains(ctx, at, scope, sid, {_sub_of(item) for item in exemption.get("observed_at_scopes") or []})
        if covers is None:
            return {**base, "reach": "unknown", "hint": "ancestry", "why": f"{who} has a {label}; whether it contains its whole scope isn't known"}, inside
        if covers and not selectors:
            return {
                **base, "reach": "exempt", "part": scope, "at": at, "category": category, "expires_on": exemption.get("expires_on"),
                "exemption_id": exemption.get("id"),
                "why": f"Exempt from {who} across its whole scope: {label}" + (f", expires {exemption.get('expires_on')}" if exemption.get("expires_on") else ""),
            }, inside
        if covers or _within(at, scope):
            inside.append({
                "kind": "exemption", "category": category, "scope": None if selectors else _lower(at),
                "text": label + (f" for resources matching {_selector_text(selectors)}" if selectors else ""),
                **({"selectors": selectors} if selectors else {}),
            })
    if trace.get("resource_selectors"):
        inside.append({
            "kind": "selectors", "scope": None, "selectors": trace["resource_selectors"],
            "text": f"resources outside its resource selectors ({_selector_text(trace['resource_selectors'])})",
        })
    return None, inside


def _evaluate(ctx: _Context, trace: dict[str, Any], target: str, sid: str, resource: dict[str, Any] | None, rule_if: Any, model_sem: str | None, row_types: list[str]) -> list[dict[str, Any]]:
    """One assignment against one target: whether it reaches it, the effect it applies there, and why not.

    Usually one result; an Enroll-mode assignment over a subscription adds one result per enrollment inside it.
    """
    who = _assignment_ref(ctx, trace)
    base = {
        "who": who, "assignment_id": trace.get("assignment_id"), "scope": trace.get("assignment_scope"),
        "reference_id": trace.get("policy_definition_reference_id"),
    }
    observed = {_lower(item) for item in trace.get("observed_subscription_ids") or []}
    is_sub = resource is None
    if resource and resource.get("target_level") and rule_if is not None:
        # A carve-out is a gap only for an eligible target, even if the assignment is Disabled or out of scope.
        applies = rule_applicability(rule_if, "auditifnotexists", resource, trace.get("parameters") or {})
        if not isinstance(applies, bool) or trace.get("definition_version_consistent") is False:
            return [{**base, "reach": "unknown", "hint": "rule", "why": f"{who}: target eligibility or the assigned rule version isn't verified"}]
        if not applies:
            return [{**base, "reach": "rule-out", "why": f"{who}: its rule doesn't select this {resource['target_level']}"}]
    reach = _contains(ctx, trace.get("assignment_scope"), target, sid, observed)
    if reach is None:
        return [{**base, "reach": "unknown", "hint": "ancestry", "why": (
            f"{who}: whether {ctx.scope_name(trace.get('assignment_scope'))} contains this "
            + ("subscription" if is_sub else "resource") + " isn't known; its management group chain wasn't read"
        )}]
    if not reach:
        scope = _lower(trace.get("assignment_scope"))
        if is_sub and _within(scope, target) and scope != _lower(target):
            removed, inside = _part_removals(ctx, trace, scope, sid, who, base)
            if removed is not None:
                return [removed]
            effect, why, hint = _validity(ctx, trace, sid, model_sem, None)
            limited = bool(inside)
            part = {
                **base, "reach": "part", "part": scope, "effect": effect, "why": why if effect is None else None,
                "note": why if effect else None, "hint": hint, "limited": limited, "inside": inside,
                "part_text": (ctx.scope_name(scope) + " except " + "; ".join(entry["text"] for entry in inside)) if inside else None,
            }
            if effect is None or _lower(trace.get("enforcement_mode")) != "enroll" or effect in {"disabled", "unrestricted"}:
                return [part]
            results = []
            for item in _enrollment_reach(ctx, trace, scope, sid, None, effect, part["note"], [], base, "proven"):
                if item["reach"] == "applies":
                    item = {**part, "effect": item["effect"], "via": "enrollment" if item.get("enrolled") else None}
                elif item["reach"] == "part":
                    item = {**item, "limited": True}
                results.append(item)
            return results
        return [{**base, "reach": "no"}]
    carve: list[dict[str, Any]] = []
    for scope in trace.get("not_scopes") or []:
        inside = _contains(ctx, scope, target, sid, set())
        if inside:
            return [{**base, "reach": "excluded", "at": scope, "why": f"Excluded from {who} by its notScope {ctx.scope_name(scope)}"}]
        if inside is None:
            return [{**base, "reach": "unknown", "hint": "ancestry", "why": f"{who} excludes {ctx.scope_name(scope)}; whether that contains this target isn't known"}]
        if is_sub and _within(scope, target):
            carve.append({"scope": _lower(scope), "kind": "notscope", "text": f"its notScope {ctx.scope_name(scope)}"})
    for exemption in _active_exemptions(trace):
        scope = exemption.get("scope")
        category = exemption.get("category") or "Exemption"
        observed_at = {_sub_of(item) for item in exemption.get("observed_at_scopes") or []}
        inside = _contains(ctx, scope, target, sid, observed_at)
        selectors = exemption.get("resource_selectors") or []
        label = f"{category} exemption {_last(exemption.get('id')) or ''} at {ctx.scope_name(scope)}".replace("  ", " ")
        if inside is None:
            return [{**base, "reach": "unknown", "hint": "ancestry", "why": f"{who} has a {label}; whether it contains this target isn't known"}]
        if inside:
            if is_sub:
                if selectors:
                    carve.append({"scope": None, "kind": "exemption", "category": category, "selectors": selectors, "text": f"{label} for resources matching {_selector_text(selectors)}"})
                    continue
                return [{**base, "reach": "exempt", "at": scope, "category": category, "expires_on": exemption.get("expires_on"), "exemption_id": exemption.get("id"), "why": f"Exempt from {who}: {label}" + (f", expires {exemption.get('expires_on')}" if exemption.get("expires_on") else "")}]
            matched = _selectors_match(selectors, resource) if selectors else True
            if matched is None:
                return [{**base, "reach": "unknown", "hint": "selectors", "why": f"{who} has a {label} whose resource selectors ({_selector_text(selectors)}) can't be evaluated for this resource"}]
            if matched:
                return [{**base, "reach": "exempt", "at": scope, "category": category, "expires_on": exemption.get("expires_on"), "exemption_id": exemption.get("id"), "why": f"Exempt from {who}: {label}" + (f", expires {exemption.get('expires_on')}" if exemption.get("expires_on") else "")}]
        elif is_sub and _within(scope, target):
            carve.append({"scope": _lower(scope), "kind": "exemption", "category": category, "text": label + (f" for resources matching {_selector_text(selectors)}" if selectors else "")})
    selectors = trace.get("resource_selectors") or []
    if selectors:
        if is_sub:
            carve.append({"scope": None, "kind": "selectors", "selectors": selectors, "text": f"resources outside its resource selectors ({_selector_text(selectors)})"})
        else:
            matched = _selectors_match(selectors, resource)
            if matched is False:
                return [{**base, "reach": "selected-out", "why": f"Outside the resource selectors of {who} ({_selector_text(selectors)})"}]
            if matched is None:
                return [{**base, "reach": "unknown", "hint": "selectors", "why": f"{who} uses resource selectors ({_selector_text(selectors)}) that can't be evaluated for this resource"}]
    parameters = trace.get("parameters") or {}
    applicability = "proven"
    if rule_if is not None:
        candidates = [resource] if resource is not None else [{"type": item} for item in row_types]
        verdicts = [rule_applicability(rule_if, _rule_effect(trace, resource), item, parameters) for item in candidates]
        detail = _rule_parameters(rule_if, parameters)
        if POTENTIAL in verdicts and True not in verdicts:
            applicability = "potential"
        if verdicts and all(item is False for item in verdicts):
            return [{**base, "reach": "rule-out", "why": f"{who}: its rule doesn't select " + ("this resource" if resource else "these resource types") + (f" with {detail}" if detail else "")}]
        if resource is not None and None in verdicts:
            return [{**base, "reach": "unknown", "hint": "rule", "why": f"{who}: whether its rule selects this resource can't be evaluated" + (f" ({detail})" if detail else "")}]
        if resource is None and None in verdicts:
            carve.append({"scope": None, "kind": "rule", "text": "resources its rule's conditions may leave out" + (f" ({detail})" if detail else "")})
    elif resource is not None and not ctx.full and [name for name in parameters if not name.startswith("__") and name != trace.get("effect_parameter_name") and name.lower() != "effect"]:
        return [{**base, "reach": "unknown", "hint": "saved", "why": f"{who} sets parameters that may limit which resources its rule selects, and this saved report didn't keep the rule"}]
    effect, note, hint = _validity(ctx, trace, sid, model_sem, resource)
    if effect is None:
        return [{**base, "reach": "unknown", "hint": hint, "why": note}]
    if _lower(trace.get("enforcement_mode")) == "enroll" and effect not in {"disabled", "unrestricted"}:
        return _enrollment_reach(ctx, trace, target, sid, resource, effect, note, carve, base, applicability)
    return [{**base, "reach": "applies", "effect": effect, "note": note, "carve": carve, "applicability": applicability}]


def _covers(other: dict[str, Any], scope: str) -> bool:
    """Whether another assignment's coverage contains a carved-out scope inside the subscription."""
    if other.get("effect") is None:
        return False
    if other["reach"] == "part":
        return not other.get("limited") and _within(scope, other["part"])
    return all(item["scope"] and not _within(scope, item["scope"]) and not _within(item["scope"], scope) for item in other.get("carve") or [])


def _reaches(other: dict[str, Any], scope: str) -> bool:
    """Like _covers, but a rule's own conditions don't count: they decide applicability, not where it's assigned."""
    if other.get("effect") is None:
        return False
    if other["reach"] == "part":
        return not other.get("limited") and _within(scope, other["part"])
    return all(
        item["scope"] and not _within(scope, item["scope"]) and not _within(item["scope"], scope)
        for item in other.get("carve") or []
        if item.get("kind") != "rule"
    )


def _excludes(entry: dict[str, Any], point: dict[str, Any]) -> bool | None:
    """Whether a carve-out without a scope (resource selectors, or an exemption limited by them) removes a point."""
    groups = entry.get("selectors")
    if groups is None:
        return None
    matched = _selectors_match(groups, point)
    if matched is None:
        return None
    return not matched if entry.get("kind") == "selectors" else matched


def _applies_at(carve: list[dict[str, Any]], point: dict[str, Any]) -> bool | None:
    """Whether an assignment reaches a point, given its carve-outs without a scope (scoped ones are areas of their own)."""
    results = [_excludes(entry, point) for entry in carve if not entry.get("scope") and entry.get("kind") != "rule"]
    return False if True in results else (None if None in results else True)


def _points(items: list[dict[str, Any]], row_types: list[str]) -> list[dict[str, Any]] | None:
    """Every kind of eligible resource the selectors in play can tell apart: each type the policy targets, in each
    location they name or any other. None when selectors name types but the targeted types aren't known."""
    groups = [
        group
        for item in items
        for entry in (item.get("carve") or []) + (item.get("inside") or [])
        if not entry.get("scope")
        for group in entry.get("selectors") or []
        if isinstance(group, dict)
    ]
    selectors = [selector for group in groups for selector in group.get("selectors") or [] if isinstance(selector, dict)]
    kinds = {_lower(selector.get("kind")) for selector in selectors}
    if "resourcetype" in kinds and not row_types:
        return None
    locations = sorted({
        str(value) for selector in selectors if _lower(selector.get("kind")) == "resourcelocation"
        for value in (selector.get("in") or []) + (selector.get("notIn") or [])
    }) + ["~any other location~"]
    return [
        {"id": f"/subscriptions/~/resourceGroups/~/providers/{kind}/~", "type": kind, "location": location}
        for kind in (row_types or ["~any type~"])
        for location in locations
    ]


def _own_carve(item: dict[str, Any]) -> list[dict[str, Any]]:
    return (item.get("inside") if item["reach"] == "part" else item.get("carve")) or []


def _scope_reach(other: dict[str, Any], scope: str) -> bool:
    """Whether another assignment's scope, less its scoped carve-outs, contains an area; its selectors are judged
    per resource by _applies_at."""
    if other.get("effect") is None:
        return False
    if other["reach"] == "part" and not _within(scope, other["part"]):
        return False
    return not any(
        entry.get("scope") and (_within(scope, entry["scope"]) or _within(entry["scope"], scope))
        for entry in _own_carve(other)
        if entry.get("kind") != "rule"
    )


def _removed(entry: dict[str, Any], points: list[dict[str, Any]] | None) -> list[dict[str, Any]] | None:
    """The eligible kinds of resource a carve-out removes: all of them for a scope, those its selectors leave out
    otherwise; None when a selector can't be evaluated."""
    if points is None:
        return None
    if entry.get("scope"):
        return points
    removed = []
    for point in points:
        out = _excludes(entry, point)
        if out is None:
            return None
        if out:
            removed.append(point)
    return removed


def _area_cover(removed: list[dict[str, Any]] | None, candidates: list[dict[str, Any]]) -> tuple[str, list[dict[str, Any]]]:
    """("hole", []) when some removed kind of resource is reached by no candidate, ("covered", the candidates reaching
    the least-covered one), or ("unsettled", []) when that can't be told. Ambiguity is never a hole."""
    if removed is None:
        return "unsettled", []
    weakest: list[dict[str, Any]] | None = None
    for point in removed:
        reach = [(other, _applies_at(_own_carve(other), point)) for other in candidates]
        cover = [other for other, ok in reach if ok]
        if not cover:
            return ("unsettled", []) if any(ok is None for _, ok in reach) else ("hole", [])
        if weakest is None or max(_rank(item) for item in cover) < max(_rank(item) for item in weakest):
            weakest = cover
    return "covered", weakest or []


def _regions(ctx: _Context, applies: list[dict[str, Any]], parts: list[dict[str, Any]], row_types: list[str]) -> list[dict[str, Any]]:
    """A subscription split into the areas assignments reach: its body, each carve-out and each child-scope part.

    Each area lists every assignment that applies an effect there, so a hole (none) or a weaker effect can be named
    exactly; areas a rule's conditions may leave out aren't split off, as that's applicability, not assignment.
    Coverage is judged per kind of eligible resource (type and location), so complementary resource selectors on
    two assignments leave no hole, a selector that leaves nothing eligible out isn't an area, and a selector that
    can't be evaluated leaves the area unsettled rather than uncovered.
    """

    def effects(items: list[dict[str, Any]]) -> list[dict[str, Any]]:
        return [
            {"effect": item["effect"], "by": item["who"], "assignment_id": item.get("assignment_id"), "reference_id": item.get("reference_id")}
            for item in sorted(items, key=lambda item: -_rank(item))
        ]

    points = _points(applies + parts, row_types)
    if points is None and not any(not entry.get("scope") and entry.get("kind") != "rule" for item in applies + parts for entry in _own_carve(item)):
        points = [{"id": "/subscriptions/~/resourceGroups/~/providers/~/~", "type": "~any type~", "location": "~any other location~"}]
    regions: list[dict[str, Any]] = []
    if applies:
        regions.append({"kind": "body", "area": None, "effects": effects(applies)})
    else:
        regions.append({"kind": "rest", "area": "outside " + "; ".join(ctx.scope_name(item["part"]) for item in parts), "effects": []})

    def add(entry: dict[str, Any], text: str, owner: dict[str, Any], pool: list[dict[str, Any]]) -> None:
        removed = _removed(entry, points)
        if removed == []:
            return
        scope = entry.get("scope")
        candidates = [other for other in pool if other is not owner and (_scope_reach(other, scope) if scope else other["reach"] != "part")]
        state, cover = _area_cover(removed, candidates)
        regions.append({
            "kind": entry.get("kind"), "category": entry.get("category"), "area": text, "carved_by": owner["who"],
            "effects": effects(cover), **({"unsettled": True} if state == "unsettled" else {}),
        })

    seen: set[tuple[Any, ...]] = set()
    for item in applies:
        for entry in item.get("carve") or []:
            if entry.get("kind") == "rule":
                continue
            key = (entry.get("kind"), entry.get("scope") or entry["text"])
            if key not in seen:
                seen.add(key)
                add(entry, entry["text"], item, applies + parts)
    for part in parts:
        cover = [part] + [other for other in applies if _reaches(other, part["part"])]
        regions.append({"kind": "part", "area": part.get("part_text") or ctx.scope_name(part["part"]), "effects": effects(cover)})
        if applies:
            continue
        # Other parts over the same or a wider scope can fill what this one leaves out.
        peers = [other for other in parts if other is not part and _within(part["part"], other["part"])]
        for entry in part.get("inside") or []:
            if entry.get("scope"):
                add(entry, f"{entry['text']} inside {ctx.scope_name(part['part'])}", part, peers)
            else:
                removed = _removed(entry, points)
                if removed == []:
                    continue
                state, cover_ = _area_cover(removed, [other for other in peers if _scope_reach(other, part["part"])])
                regions.append({
                    "kind": entry.get("kind"), "category": entry.get("category"), "carved_by": part["who"],
                    "area": f"{entry['text']} inside {ctx.scope_name(part['part'])}", "effects": effects(cover_),
                    **({"unsettled": True} if state == "unsettled" else {}),
                })
    return regions


def _layer(ctx: _Context, item: dict[str, Any], whole: bool) -> dict[str, Any]:
    if item["reach"] == "part":
        where = item.get("part_text") or ctx.scope_name(item["part"])
    elif whole:
        where = "all of it"
    else:
        where = "all of it except " + "; ".join(entry["text"] for entry in item.get("open") or item.get("carve") or [])
    return {
        "effect": item.get("effect"),
        "label": EFFECT_LABEL.get(item.get("effect") or "", "Not verified"),
        "by": item["who"],
        "assignment_id": item.get("assignment_id"),
        "reference_id": item.get("reference_id"),
        "where": where,
        "whole": whole,
        "note": item.get("note"),
        "via": item.get("via"),
        "applicability": item.get("applicability"),
    }


def _combine(ctx: _Context, traces: list[dict[str, Any]], target: str, sid: str, resource: dict[str, Any] | None, rule_if: Any, model_sem: str | None, absent: tuple[bool, str, str], row_types: list[str]) -> dict[str, Any]:
    """Every assignment that could reach a target, combined: the strongest applying effect decides, all stay listed."""
    results = [item for trace in traces for item in _evaluate(ctx, trace, target, sid, resource, rule_if, model_sem, row_types)]
    applies = [item for item in results if item["reach"] == "applies"]
    parts = [item for item in results if item["reach"] == "part" and item.get("effect")]
    unknown = [item for item in results if item["reach"] == "unknown"] + [
        {**item, "why": item["why"]} for item in results if item["reach"] == "part" and not item.get("effect")
    ]
    blocked = [item for item in results if item["reach"] in {"excluded", "exempt", "selected-out", "rule-out"} and not item.get("part")]
    # An assignment below the subscription whose own exclusion or exemption takes in its whole scope: it applies
    # nothing here, but it's listed, and it says nothing about the subscription as a whole.
    within = [item for item in results if item["reach"] in {"excluded", "exempt"} and item.get("part")]
    within_why = [item["why"] for item in within]
    hints = sorted({item["hint"] for item in unknown if item.get("hint")})
    if resource is None:
        for item in applies:
            item["open"] = [
                entry for entry in item["carve"]
                if not (entry["scope"] and any(other is not item and _rank(other) >= _rank(item) and _covers(other, entry["scope"]) for other in applies + parts))
            ]
        whole = [item for item in applies if not item["open"]]
    else:
        whole = applies
    layers = [_layer(ctx, item, item in whole) for item in sorted(applies + parts, key=lambda item: -_rank(item))]
    blocked_out = [
        {
            "reach": item["reach"], "why": item["why"], "at": item.get("at"), "category": item.get("category"),
            "expires_on": item.get("expires_on"), "exemption_id": item.get("exemption_id"),
            **({"part": item["part"], "assignment_id": item.get("assignment_id")} if item.get("part") else {}),
        }
        for item in blocked + within
    ]
    common = {"layers": layers, "blocked": blocked_out, "unverified": [item["why"] for item in unknown], "hints": hints}
    if resource is None and (applies or parts):
        common["regions"] = _regions(ctx, applies, parts, row_types)
    if whole:
        top = max(whole, key=_rank)
        proven = [item for item in whole if _rank(item) == _rank(top) and item.get("applicability") != "potential"]
        common["applicability"] = "proven" if proven else "potential"
        notes = [
            f"{EFFECT_LABEL[item['effect']]} applies to {layer['where']} via {item['who']}"
            + (f" ({item['via']})" if item.get("via") else "")
            for item, layer in ((item, _layer(ctx, item, False)) for item in applies + parts)
            if item not in whole and _rank(item) > _rank(top)
        ] + within_why
        # Another assignment whose reach or effect isn't settled could apply something stronger here.
        common["at_least"] = bool(unknown) and _rank(top) < EFFECT_RANK["deny"]
        return {"result": "APPLIED", "effect": top["effect"], "by": top["who"], "assignment_id": top.get("assignment_id"), "note": top.get("note"), "reasons": [], "notes": notes, **common}
    if applies or parts:
        top = max(applies + parts, key=_rank)
        reasons = [
            f"{EFFECT_LABEL[item['effect']]} via {item['who']} " + (
                f"covers only {item.get('part_text') or ctx.scope_name(item['part'])}" if item["reach"] == "part"
                else "doesn't reach " + "; ".join(entry["text"] for entry in item["open"])
            )
            for item in sorted(applies + parts, key=lambda item: -_rank(item))
        ]
        reasons += [item["why"] for item in blocked] + within_why + [item["why"] for item in unknown]
        return {"result": "PARTIAL", "effect": top["effect"], "by": top["who"], "assignment_id": top.get("assignment_id"), "note": top.get("note"), "reasons": reasons, "notes": [], **common}
    if unknown:
        return {"result": "UNVERIFIED", "effect": None, "reasons": [item["why"] for item in unknown] + [item["why"] for item in blocked] + within_why, "notes": [], **common}
    if blocked:
        kinds = {item["reach"] for item in blocked}
        result = (
            "EXEMPT" if kinds == {"exempt"}
            else "OUT_OF_ROLLOUT" if kinds == {"selected-out"}
            else "RULE_OUT" if kinds == {"rule-out"}
            else "EXCLUDED"
        )
        return {"result": result, "effect": None, "reasons": [item["why"] for item in blocked] + within_why, "notes": [], **common}
    sure, note, hint = absent
    if sure:
        return {
            "result": "NOT_APPLIED",
            "effect": None,
            "reasons": [note or ("No assignment of this policy applies an effect anywhere in it" if within else "No assignment of this policy reaches it")] + within_why,
            "notes": [],
            **{**common, "hints": sorted(set(hints) | ({hint} if hint else set()))},
        }
    return {"result": "UNVERIFIED", "effect": None, "reasons": [note] + within_why, "notes": [], **{**common, "hints": sorted(set(hints) | {hint})}}


def target_label(item: dict[str, Any]) -> str:
    if item.get("plans"):
        return "; ".join(f"{plan['plan']}: {plan['label']}" for plan in item["plans"])
    if item.get("result") == "APPLIED":
        label = EFFECT_LABEL.get(item.get("effect") or "", "Applied")
        if item.get("at_least"):
            label = "At least " + label
        if item.get("applicability") == "potential":
            label += " where its conditions match"
        return label
    if item.get("result") == "NOT_APPLIED" and item.get("applicability") == "potential":
        return "Not applied, if the policy covers it"
    if item.get("result") == "PARTIAL":
        return "Partly: " + EFFECT_LABEL.get(item.get("effect") or "", "")
    return RESULT_LABEL.get(item.get("result") or "", str(item.get("result")))


def _tally(items: list[dict[str, Any]]) -> list[dict[str, Any]]:
    counts: dict[str, dict[str, Any]] = {}
    for item in items:
        label = target_label(item)
        entry = counts.setdefault(label, {"label": label, "count": 0, "result": item["result"], "effect": item.get("effect")})
        entry["count"] += 1
    return sorted(counts.values(), key=lambda entry: (-EFFECT_RANK.get(entry["effect"] or "", -1) if entry["result"] == "APPLIED" else 10, entry["label"]))


def _row_key(definition_id: str) -> str:
    return "p" + hashlib.sha1(definition_id.encode("utf-8")).hexdigest()[:10]


def _trace_key(trace: dict[str, Any]) -> tuple[str, str, str]:
    return (
        _lower(trace.get("assignment_id")),
        _lower(trace.get("definition_id")),
        str(trace.get("policy_definition_reference_id") or ""),
    )


def _known_resource(ctx: _Context, resource_id: str) -> bool | None:
    """Whether a record's resource is in this report's reads; None unless the read for its own scope completed."""
    if resource_id in ctx.by_id:
        return True
    resource_type = _resource_id_type(resource_id)
    if resource_type == DEPLOYMENT_TYPE:
        account = resource_id.rsplit("/deployments/", 1)[0]
        items = (ctx.deployments or {}).get(account)
        if items is None:
            return None
        if any(_lower(item.get("id")) == resource_id for item in items):
            return True
        return False if ctx.deployments_read(account)[0] == "complete" else None
    if resource_type not in AI_PRIMARY_TYPES:
        return None
    return False if ctx.inventory_read(_sub_of(resource_id))[0] == "complete" else None


def _assignment_reaches(ctx: _Context, trace: dict[str, Any], resource_id: str, sid: str) -> tuple[bool | None, str | None]:
    """Whether a record's resource sits inside the assignment's scope and outside its exclusions."""
    observed = {_lower(item) for item in trace.get("observed_subscription_ids") or []}
    inside = _contains(ctx, trace.get("assignment_scope"), resource_id, sid, observed)
    if inside is False:
        return False, "Its resource is outside its assignment's scope."
    if any(_contains(ctx, item, resource_id, sid, set()) for item in trace.get("not_scopes") or []):
        return False, "Its resource is excluded from its assignment (not scopes)."
    return inside, None


def _link_states(ctx: _Context, traces: list[dict[str, Any]], states: list[dict[str, Any]]) -> tuple[dict[str, list[dict[str, Any]]], list[dict[str, Any]]]:
    """Attach each compliance record to the one policy it reports on, or say exactly why it can't be attached.

    A record is attached only when its subscription, assignment, definition and member match a kept assignment, and,
    where this report has the full evidence, when its resource is of a type the policy targets, sits inside the
    assignment's scope and isn't missing from this report's reads. Policy Insights lowercases member reference IDs,
    so references are compared without case; when several members of the same assignment, initiative and definition
    share those letters, the record lists them all.
    """
    linked: dict[str, list[dict[str, Any]]] = {}
    unlinked: list[dict[str, Any]] = []
    assignments = {_lower(trace.get("assignment_id")) for trace in traces}
    for state in states:
        record = _state_record(ctx, state)
        assignment = _lower(state.get("policyAssignmentId"))
        definition = _lower(state.get("policyDefinitionId"))
        reference = str(state.get("policyDefinitionReferenceId") or "")
        initiative = _lower(state.get("policySetDefinitionId"))
        resource_id = _lower(state.get("resourceId"))
        resource_sub = _sub_of(resource_id)
        reason = None
        if not resource_id:
            reason = "It has no resource ID."
        elif _lower(state.get("subscriptionId")) and resource_sub and _lower(state.get("subscriptionId")) != resource_sub:
            reason = "Its subscription ID doesn't match the subscription in its resource ID."
        elif resource_sub not in ctx.sub_ids:
            reason = "Its resource is in a subscription this report didn't assess."
        candidates = [
            trace
            for trace in traces
            if _lower(trace.get("assignment_id")) == assignment
            and _lower(trace.get("definition_id")) == definition
            and str(trace.get("policy_definition_reference_id") or "").casefold() == reference.casefold()
            and (not initiative or _lower(trace.get("initiative_id")) == initiative)
        ]
        if reason is None and not candidates:
            reason = (
                "Its assignment is kept, but not this definition and member."
                if assignment in assignments
                else "Its assignment isn't among the assignments this report kept."
            )
        if reason is None and ctx.full:
            # The same checks the scenario decisions apply: exact resource type, assignment scope, and presence.
            typed = [trace for trace in candidates if _state_relevant_to_trace(state, trace)]
            if not typed:
                reason = f"Its resource type ({_resource_id_type(resource_id) or 'unknown'}) isn't one this policy targets."
            else:
                reach = [_assignment_reaches(ctx, trace, resource_id, resource_sub) for trace in typed]
                if all(inside is False for inside, _ in reach):
                    reason = next(why for _, why in reach if why)
                else:
                    candidates = [trace for trace, (inside, _) in zip(typed, reach) if inside is not False]
                    if _known_resource(ctx, resource_id) is False:
                        reason = "Its resource isn't in this report's inventory; it may have been deleted or moved since."
        if reason:
            unlinked.append({**record, "definition_id": state.get("policyDefinitionId"), "reason": reason})
            continue
        exact = {str(trace.get("policy_definition_reference_id") or "") for trace in candidates}
        # Every candidate shares this definition, so the record belongs to this policy either way; which member it
        # came from stays open when several members' references differ only in case (Policy Insights lowercases them).
        if len(exact) > 1 and (reference not in exact or reference == reference.lower()):
            record["members"] = sorted(exact)
        linked.setdefault(definition, []).append(record)
    return linked, unlinked


def _state_record(ctx: _Context, state: dict[str, Any]) -> dict[str, Any]:
    resource_id = state.get("resourceId") or ""
    return {
        "resource_id": resource_id,
        "resource_name": ctx.names.get(_lower(resource_id)) or _last(resource_id),
        "subscription_id": _lower(state.get("subscriptionId")) or _sub_of(resource_id),
        "state": state.get("complianceState") or "Unknown",
        "assignment_id": state.get("policyAssignmentId"),
        "initiative_id": state.get("policySetDefinitionId") or None,
        "reference_id": state.get("policyDefinitionReferenceId") or None,
        "timestamp": state.get("timestamp"),
    }


def _states_read(ctx: _Context, component: str, kept: list[dict[str, Any]]) -> tuple[str, int | None]:
    """How one compliance read went: complete, partial, failed or absent, and how many records it returned."""
    source = [item for item in ctx.sources if _lower(item.get("component")) == component]
    returned = sum(int(item["item_count"]) for item in source) if source and all(
        item.get("item_count") is not None for item in source
    ) else None
    if returned is not None and returned < len(kept):
        returned = None
    gap = any(_lower(item.get("component")) == component for item in ctx.gaps)
    if not source:
        return ("partial" if kept else "failed" if gap else "absent"), returned
    if all(item.get("complete") is True for item in source) and not gap:
        return "complete", returned
    return ("partial" if returned or kept else "failed"), returned or None


def build_policy_register(payload: dict[str, Any]) -> dict[str, Any]:
    evidence = payload.get("policy_evidence")
    full = isinstance(evidence, dict) and evidence.get("version") == 1
    ctx = _Context(payload, evidence if full else None)
    decisions = [item for item in payload.get("policy_decisions") or [] if isinstance(item, dict)]
    findings = {item.get("finding_id") for item in payload.get("findings") or [] if isinstance(item, dict)}
    if full:
        traces = [item for item in evidence.get("traces") or [] if isinstance(item, dict)]
        definitions = {_lower(key): value for key, value in (evidence.get("definitions") or {}).items() if isinstance(value, dict)}
        states = [item for item in evidence.get("states") or [] if isinstance(item, dict)]
        unreadable = [item for item in evidence.get("unreadable_traces") or [] if isinstance(item, dict)]
    else:
        seen: dict[tuple[str, str, str], dict[str, Any]] = {}
        for decision in decisions:
            for trace in decision.get("traces") or []:
                if isinstance(trace, dict):
                    seen.setdefault(_trace_key(trace), trace)
        traces = list(seen.values())
        definitions = {}
        kept: dict[str, dict[str, Any]] = {}
        for decision in decisions:
            for state in decision.get("policy_state_evidence") or []:
                if isinstance(state, dict):
                    key = "|".join(
                        str(state.get(name) or "").lower()
                        for name in ("resourceId", "policyAssignmentId", "policyDefinitionId", "policyDefinitionReferenceId")
                    )
                    kept.setdefault(key, state)
        states = list(kept.values())
        unreadable = []
    # Records from a read that stopped early are kept and counted, but the read isn't treated as complete: a policy
    # with no non-compliant record is then not known to be clean.
    states_read, states_returned = _states_read(ctx, "azure policy states", states)
    # The enablement definitions' compliance comes only from their own read, never from the AI-only states read.
    enable_states = [item for item in (ctx.enablement or {}).get("states") or [] if isinstance(item, dict)]
    enable_read = _states_read(ctx, "azure policy enablement states", enable_states)
    decisions_by_trace: dict[tuple[str, str, str], set[str]] = {}
    decisions_by_scenario: dict[str, set[str]] = {}
    for decision in decisions:
        fid = decision.get("decision_id")
        if fid not in findings:
            continue
        decisions_by_scenario.setdefault(str(decision.get("scenario") or ""), set()).add(fid)
        for trace in decision.get("traces") or []:
            if isinstance(trace, dict):
                decisions_by_trace.setdefault(_trace_key(trace), set()).add(fid)

    by_definition: dict[str, list[dict[str, Any]]] = {}
    for trace in traces:
        by_definition.setdefault(_lower(trace.get("definition_id")), []).append(trace)
    ids = [check["definition_id"] for check in POLICY_CHECKS]
    ids += sorted(key for key in by_definition if key not in POLICY_CHECK_BY_ID)
    enable_ids = {
        key for key in ids
        if _enablement_spec(POLICY_CHECK_BY_ID.get(key), definitions.get(key) or {}, by_definition.get(key, []))
    }
    linked_states, unlinked = _link_states(ctx, [t for t in traces if _lower(t.get("definition_id")) not in enable_ids], states)
    linked_enable, unlinked_enable = _link_states(ctx, [t for t in traces if _lower(t.get("definition_id")) in enable_ids], enable_states)
    rows = []
    for definition_id in ids:
        check = POLICY_CHECK_BY_ID.get(definition_id)
        row_traces = by_definition.get(definition_id, [])
        summary = definitions.get(definition_id) or {}
        if check and check["legacy"] and not row_traces and not summary:
            continue
        row = _row(
            ctx,
            definition_id,
            check,
            row_traces,
            summary,
            definitions,
            (linked_enable if definition_id in enable_ids else linked_states).get(definition_id, []),
            bool(states),
            unreadable,
            states_read,
            states_returned,
            enable_read=(enable_read[0], enable_read[1], bool(enable_states)),
        )
        links = set()
        for trace in row_traces:
            links |= decisions_by_trace.get(_trace_key(trace), set())
        for scenario in (check or {}).get("scenarios", []):
            links |= decisions_by_scenario.get(scenario, set())
        row["finding_ids"] = sorted(links)
        rows.append(row)
    rows.sort(
        key=lambda row: (
            list(POLICY_FAMILIES).index(row["family"]),
            GUARDRAIL_ORDER.index(row["guardrail"]) if row["guardrail"] in GUARDRAIL_ORDER else 99,
            row["assigned_status"] != "ASSIGNED",
            row["name"].lower(),
        )
    )

    kept_traces = [trace for row in rows for trace in by_definition.get(row["definition_id"], [])]
    limitations = []
    if not full:
        limitations.append(
            "This report was saved before AIxSec kept every AI policy assignment, so only assignments linked to a "
            "scenario finding are shown, and policy rules and model deployments weren't kept. Whether other policies "
            "are assigned isn't verified; run AIxSec again to check."
        )
    if states_returned and not states:
        limitations.append(
            f"Azure Policy returned {states_returned} compliance records for AI resources, but this saved report didn't keep them."
        )
    if states_read == "partial":
        limitations.append(
            "The AI resource policy compliance read didn't complete"
            + (f" ({_plural(states_returned, 'record')} returned before it stopped)" if states_returned else "")
            + ", so a policy without a non-compliant record here isn't shown as compliant."
        )
    elif states_read == "failed":
        limitations.append("The AI resource policy compliance read failed; this does not describe the separate Defender and Sentinel read.")
    if unreadable:
        limitations.append(
            f"{_plural(len(unreadable), 'assigned definition')} couldn't be read, so whether they govern AI resources is unknown."
        )
    for sub in ctx.subscriptions:
        if full and not ctx.assignments_read(sub["id"]):
            limitations.append(
                f"Policy assignments for {sub['name']} weren't read completely, so whether any policy is assigned there isn't verified."
            )
        elif full and not ctx.descendants_listed(sub["id"]):
            limitations.append(
                f"Assignments made directly on resource groups or resources in {sub['name']} weren't listed; "
                "resources there can't be confirmed as not covered."
            )
        state, detail = ctx.inventory_read(sub["id"])
        if full and state != "complete":
            limitations.append(
                f"The AI resource inventory read for {sub['name']} {detail}, so AI resources there may be missing from every policy below."
            )
    partly_read = {_lower(item["id"]): item["name"] for row in rows for item in row["coverage"]["unread_accounts"]}
    if partly_read:
        limitations.append(
            f"Model deployment reads didn't complete for {_names(sorted(partly_read.values()))}, so deployments there may be "
            "missing from the policies that select model deployments."
        )
    enroll = [trace for trace in kept_traces if _lower(trace.get("enforcement_mode")) == "enroll"]
    if any("enrollments" not in trace for trace in enroll):
        limitations.append(
            "This report didn't read policy enrollments, so where its Enroll-mode assignments enforce isn't verified."
        )
    elif enroll:
        unread_subs = [
            sub["name"]
            for sub in ctx.subscriptions
            if not ctx.enrollments_read(sub["id"])
            and any(sub["id"] in {_lower(item) for item in trace.get("observed_subscription_ids") or []} for trace in enroll)
        ]
        if unread_subs:
            limitations.append(
                f"Policy enrollment reads didn't complete for {_names(unread_subs)}, so where Enroll-mode assignments enforce there isn't verified."
            )
    limitations += _enablement_limitations(ctx, rows, full, enable_read[0])
    excluded = sum(len(row["states"]["records_not_counted"]) for row in rows if row["enablement"])
    counts = {
        "policies": len(rows),
        "catalog_policies": sum(1 for row in rows if row["catalog"]),
        "other_ai_policies": sum(1 for row in rows if not row["catalog"] and not row.get("enablement")),
        "enablement_policies": sum(1 for row in rows if row.get("enablement")),
        "definitions_found": sum(1 for row in rows if row["definition_status"] == "FOUND"),
        "assigned_policies": sum(1 for row in rows if row["assigned_status"] == "ASSIGNED"),
        "assignments": len({_lower(trace.get("assignment_id")) for trace in kept_traces}),
        "initiatives": len({_lower(trace.get("initiative_id")) for trace in kept_traces if trace.get("initiative_id")}),
        "states_returned": states_returned,
        "states_read": states_read,
        "states_kept": len(states),
        "enablement_states_read": enable_read[0],
        "enablement_states_returned": enable_read[1],
        "enablement_states_kept": len(enable_states),
        "enablement_states_linked": sum(len(items) for items in linked_enable.values()) - excluded,
        "enablement_states_excluded": excluded,
        "enablement_states_unlinked": len(unlinked_enable),
        "states_linked": sum(len(items) for items in linked_states.values()),
        "states_unlinked": len(unlinked),
        "subscriptions": len(ctx.subscriptions),
        "by_band": {
            band: sum(1 for row in rows if row["band"] == band)
            for band in ("GET_EVIDENCE", "VERIFY_DECIDE", "CONFIGURED", "INFORMATION")
        },
        "gaps": _gap_counts(rows),
    }
    return {
        "version": 1,
        "evidence": "full" if full else "saved-decisions",
        "subscriptions": ctx.subscriptions,
        "counts": counts,
        "rows": rows,
        "unlinked_states": [
            {**record, "stream": stream}
            for stream, records in (("AI resources", unlinked), ("Defender and Sentinel", unlinked_enable))
            for record in records
        ],
        "unreadable_assignments": unreadable,
        "limitations": limitations,
    }


def _enablement_limitations(ctx: _Context, rows: list[dict[str, Any]], full: bool, read: str) -> list[str]:
    """What the Defender plan and Sentinel checks couldn't settle, said once for all of them."""
    enablement = [row for row in rows if row.get("enablement")]
    if not enablement or not full:
        return []
    if ctx.enablement is None:
        return [
            "This report was saved before AIxSec checked the Defender for Cloud plan and Microsoft Sentinel onboarding "
            "policies, so whether they're assigned or have gaps isn't verified; run AIxSec again to check them."
        ]
    result = []
    unsupported = ctx.enablement.get("unverified_bindings") or []
    if unsupported:
        result.append(
            f"Enablement not verified for {_plural(len(unsupported), 'assignment or member')}: the exact rule, selected "
            "plan, version or deployment target could not be established. See policy_evidence.enablement.unverified_bindings in report.json."
        )
    if any(row["assigned_status"] == "ASSIGNED" for row in enablement) and read != "complete":
        result.append(
            "Azure Policy compliance for the Defender for Cloud plan and Microsoft Sentinel policies "
            + {
                "absent": "wasn't read for this report",
                "failed": "couldn't be read",
                "partial": "wasn't read completely",
            }.get(read, "wasn't read completely")
            + ", so a subscription or workspace without a non-compliant record there isn't shown as compliant."
        )
    sentinel = any(row["enablement"]["control"] == "sentinel" for row in enablement)
    unread = int(ctx.enablement.get("diagnostic_settings_unread") or 0) if sentinel else 0
    if unread:
        result.append(
            f"Diagnostic settings weren't read completely for {_plural(unread, 'AI or linked resource')}, so a configured destination "
            "may be missing from the Microsoft Sentinel onboarding policies."
        )
    outside = int(ctx.enablement.get("workspaces_outside_scope") or 0) if sentinel else 0
    if outside:
        result.append(
            f"{_plural(outside, 'workspace')} configured for AI logs {'is' if outside == 1 else 'are'} outside the assessed "
            "subscriptions, so whether a Microsoft Sentinel onboarding policy covers "
            + ("it" if outside == 1 else "them") + " isn't assessed."
        )
    if sentinel and ctx.enablement.get("discovery_incomplete"):
        result.append("Some configured log destinations or links to AI resources couldn't be verified; Sentinel coverage may be incomplete.")
    elif sentinel and ctx.enablement.get("unverified_source_links"):
        result.append("Some source links to AI couldn't be verified. Their workspaces are included through independent AI links.")
    return result


def _gap_counts(rows: list[dict[str, Any]]) -> dict[str, Any]:
    """How many policies have a confirmed gap, by kind and family, and what they impact; the rest are counted apart."""
    gaps = [row for row in rows if row["gap"]["status"] == "GAP"]
    impacted = {_lower(item["id"]) for row in gaps for item in row["gap"]["impact"]["resources"]}
    # A subscription a Defender plan policy leaves exposed is a scope, not a resource, so it's counted apart.
    subscriptions = {item for item in impacted if re.fullmatch(r"/subscriptions/[^/]+", item)}
    impacted -= subscriptions
    return {
        "policies": len(gaps),
        "by_kind": {kind: sum(1 for row in gaps if kind in row["gap"]["kinds"]) for kind in GAP_KINDS},
        "by_family": {family: sum(1 for row in gaps if row["family"] == family) for family in POLICY_FAMILIES},
        "impacted_resources": len(impacted),
        "impacted_subscriptions": len(subscriptions),
        "noncompliant_records": sum((row["states"]["counts"] or {}).get("NonCompliant", 0) for row in gaps),
        "by_impact": {
            status: sum(1 for row in gaps if row["gap"]["impact"]["status"] == status) for status in ("affected", "none", "unknown")
        },
        "assigned_no_gap": sum(1 for row in rows if row["gap"]["status"] == "NONE"),
        "assigned_uncertain": sum(1 for row in rows if row["gap"]["status"] == "UNCERTAIN"),
        "not_assigned": sum(1 for row in rows if row["gap"]["status"] == "NOT_ASSIGNED"),
        "not_verified": sum(1 for row in rows if row["gap"]["status"] == "NOT_VERIFIED"),
    }


def _row_types(check: dict[str, Any] | None, summary: dict[str, Any], traces: list[dict[str, Any]]) -> tuple[list[str], str]:
    rule_types = summary.get("ai_resource_types") or sorted(
        {
            item
            for trace in traces
            if trace.get("semantics") != "unreadable"
            for item in trace.get("rule_resource_types") or []
            if "/" in str(item).strip("/") and _service_of_type(str(item))
        }
    )
    if rule_types:
        return sorted({_inventory_type(item) for item in rule_types}), "rule"
    if check:
        return sorted(check.get("types") or {item for service in check["services"] for item in SERVICE_TYPES[service]}), "catalog"
    custom = sorted(
        {_inventory_type(str(item)) for trace in traces for item in trace.get("target_resource_types") or [] if "/" in str(item)}
    )
    return custom, ("rule" if custom else "unknown")


def _unverified_types(check: dict[str, Any] | None, basis: str, version: str | None, full: bool) -> dict[str, str]:
    """Types a definition's version isn't known to select, when its rule wasn't available to read them from."""
    if basis != "catalog" or not check:
        return {}
    why = "this scan didn't read its definition" if full else "this report didn't keep its rule"
    result = {}
    for service, versions in (check.get("service_versions") or {}).items():
        if version not in versions:
            for resource_type in SERVICE_TYPES.get(service, []):
                result[resource_type] = (
                    f"Whether version {version or 'unknown'} of this definition covers "
                    f"{POLICY_SERVICES.get(service, service)} isn't known, and {why}"
                )
    return result


def _targets(
    ctx: _Context,
    target_types: list[str],
    rule_if: Any,
    kinds: set[str],
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """The resources and model deployments in scope that this definition's rule can select, plus unread accounts."""

    def selectable(resource: dict[str, Any]) -> bool:
        # An assignment can set any allowed effect and its own parameters, so a resource is left out only when the
        # rule can't select it under either applicability mode, whatever those parameters are.
        if rule_if is not None and rule_applicability(rule_if, "", resource, {}) is False:
            return False
        return not (kinds and resource.get("kind") and str(resource["kind"]).lower() not in kinds)

    eligible = []
    wanted = set(target_types)
    for item in ctx.inventory:
        if _inventory_type(str(item.get("type") or "")) not in wanted:
            continue
        resource = {
            "id": item["id"],
            "name": item.get("name") or _last(item["id"]),
            "type": item.get("type"),
            "kind": item.get("kind"),
            "location": item.get("location"),
            "resource_group": item.get("resource_group"),
            "subscription_id": _lower(item.get("subscription_id")) or _sub_of(item["id"]),
        }
        if selectable(resource):
            eligible.append(resource)
    unread = []
    if DEPLOYMENT_TYPE in wanted and ctx.deployments is not None:
        accounts = {_lower(key): value for key, value in ctx.deployments.items()}
        # Accounts the collector lists deployments for, even when this report has no entry for them.
        for item in ctx.inventory:
            if _lower(item.get("type")) == "microsoft.cognitiveservices/accounts" and _lower(item.get("kind")) in {"openai", "aiservices"}:
                accounts.setdefault(_lower(item["id"]), None)
        for account_id, items in sorted(accounts.items()):
            sid = _sub_of(account_id)
            if sid not in ctx.sub_ids:
                continue
            account = ctx.by_id.get(account_id) or {}
            account_name = account.get("name") or _last(account_id)
            state, detail = ctx.deployments_read(account_id)
            if items is None and state == "complete":
                state, detail = "unknown", "isn't recorded in this report"
            if state != "complete":
                # A partial list still names real deployments; they stay targets, and the account is flagged as incomplete.
                unread.append(
                    {
                        "id": account.get("id") or account_id,
                        "name": account_name,
                        "subscription_id": sid,
                        "state": state,
                        "detail": detail,
                        "listed": len(items or []),
                    }
                )
            for item in items or []:
                resource = {
                    "id": item.get("id"),
                    "name": f"{account_name}/{item.get('name') or _last(item.get('id'))}",
                    "policy_name": item.get("name") or _last(item.get("id")),
                    "type": "Microsoft.CognitiveServices/accounts/deployments",
                    "kind": None,
                    "location": None,
                    "resource_group": account.get("resource_group"),
                    "subscription_id": sid,
                    "model": " ".join(str(part) for part in (item.get("model_name"), item.get("model_version")) if part) or None,
                }
                if resource["id"] and selectable(resource):
                    eligible.append(resource)
    return eligible, unread


def _selected_controls(spec: dict[str, Any]) -> list[str]:
    return spec.get("controls") or [spec["control"]]


def _enablement_spec(check: dict[str, Any] | None, summary: dict[str, Any], traces: list[dict[str, Any]]) -> dict[str, Any] | None:
    """What an enablement check requires: from its own rule when read, else from the catalog for a built-in.

    A built-in whose rule was read but doesn't match the requirement AIxSec knows is flagged, so its targets stay
    unverified instead of being judged on an assumption.
    """
    selected = [trace["enablement"] for trace in traces if trace.get("enablement")]
    if selected:
        controls = sorted({key for item in selected for key in _selected_controls(item)})
        spec = {**selected[0], "basis": "rule"}
        if len(controls) > 1:
            spec.update(control="defender-plans", controls=controls, plan=None)
        return spec
    spec = summary.get("enablement")
    if isinstance(spec, dict):
        return {**spec, "basis": "rule"}
    catalog = (check or {}).get("enablement")
    if not catalog:
        return None
    unrecognized = bool(traces or summary)
    return {**catalog, "basis": "catalog", **({"unrecognized": True} if unrecognized else {})}


def _enablement_requirement(spec: dict[str, Any]) -> str:
    control = ENABLEMENT_CONTROLS[spec["control"]]
    deploys = "deployifnotexists" in (spec.get("effects") or [])
    extra = "; it also requires " + "; ".join(spec["extra"]) if spec.get("extra") else ""
    if spec["level"] == "subscription":
        plans = " and ".join(ENABLEMENT_CONTROLS[key]["plan"] for key in _selected_controls(spec))
        return (
            f"Requires pricing tier Standard for {control['label']} ({plans}) where selected by the assignment{extra}."
            + (" DeployIfNotExists requests configuration; it doesn't prove deployment succeeded." if deploys else "")
        )
    if spec["mechanism"] == "onboarding-state":
        return (
            "Each Log Analytics workspace must be onboarded to Microsoft Sentinel (its "
            f"Microsoft.SecurityInsights/onboardingStates resource exists){extra}"
            + ("; DeployIfNotExists requests onboarding but doesn't prove it succeeded." if deploys else ".")
        )
    return (
        "Each Log Analytics workspace must have the Microsoft Sentinel solution (OMSGallery/SecurityInsights) installed "
        f"for that same workspace{extra}" + ("; DeployIfNotExists requests deployment but doesn't prove it succeeded." if deploys else ".")
    )


def _deployment_review(spec: dict[str, Any]) -> str:
    review = "Review costs, data sharing and any extensions" if spec["level"] == "subscription" else "Review costs and data sharing"
    return (
        f"{review} before deployment. Confirm the assignment's managed identity has the required roles at the target. "
        "For existing targets, run a remediation task only for confirmed, approved changes."
    )


def _matching_layers(target: dict[str, Any], records: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """A subscription can have different plans selected by different members of the same initiative."""
    keys = {
        (_lower(r["assignment_id"]), _lower(r.get("reference_id"))) for r in records
        if _lower(r["resource_id"]) == _lower(target["id"])
    }
    return [
        layer for layer in target["layers"]
        if (_lower(layer["assignment_id"]), _lower(layer.get("reference_id"))) in keys
    ]


def _enablement_fix(spec: dict[str, Any], resources: list[dict[str, Any]], records: list[dict[str, Any]]) -> str:
    """Use the exact assignment/member that produced a record, not the strongest effect elsewhere."""
    effects = {
        layer["effect"] for target in resources for layer in _matching_layers(target, records)
    }
    where = "Defender for Cloud › Environment settings › Defender plans" if spec["level"] == "subscription" else "Microsoft Sentinel › Workspaces"
    review = "Review the selected plans, extensions and data sharing. " if spec.get("extra") and spec["level"] == "subscription" else ""
    action = f"Compare the last Policy evaluation with current settings in {where}. {review}Correct only confirmed differences and re-evaluate."
    if "deployifnotexists" in effects:
        action += " " + _deployment_review(spec)
    return action


def _enablement_targets(ctx: _Context, spec: dict[str, Any]) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[str]]:
    """The subscriptions or workspaces an enablement check is about, each with its state as actually read.

    A Defender plan matters for each assessed subscription that holds AI resources; one with none, read completely,
    isn't a target, and one whose AI inventory read didn't complete is returned apart, as not settled. Sentinel
    onboarding matters for each assessed workspace configured for AI resources' logs; reads that may have missed
    one are returned as notes.
    """
    evidence = ctx.enablement
    if evidence is None:
        return [], [], ["this report was saved before AIxSec checked the Defender for Cloud plan and Microsoft Sentinel onboarding policies"]
    targets: list[dict[str, Any]] = []
    unsettled: list[dict[str, Any]] = []
    notes: list[str] = []
    if spec["level"] == "subscription":
        plans = evidence.get("subscriptions") or {}
        for sub in ctx.subscriptions:
            sid = sub["id"]
            count = sum(
                1 for item in ctx.inventory
                if _lower(item.get("subscription_id") or _sub_of(item.get("id"))) == sid
                and _inventory_type(str(item.get("type") or "")) in AI_PRIMARY_TYPES
            )
            if not count:
                state, detail = ctx.inventory_read(sid)
                if state != "complete":
                    unsettled.append({"id": sid, "name": sub["name"], "state": state, "detail": detail})
                continue
            evidence = plans.get(sid) or {}
            for key in _selected_controls(spec):
                control = ENABLEMENT_CONTROLS[key]
                plan = (evidence.get("plans") or {}).get(control["plan"]) or {}
                tier = _lower(plan.get("tier"))
                state = "on" if tier == "standard" else "off" if tier == "free" else "unknown"
                targets.append({
                    "id": "/subscriptions/" + sid, "name": sub["name"], "type": "Microsoft.Resources/subscriptions",
                    "policy_name": sid, "target_level": "subscription", "control": key, "plan": control["plan"],
                    "kind": None, "location": None, "resource_group": None, "subscription_id": sid,
                    "id_label": "Subscription ID", "relevance": f"Holds {_plural(count, 'AI resource')}",
                    "actual": {
                        "state": state, "complete": evidence.get("pricings_read") == "complete",
                        "text": {
                            "on": f"{control['label']} plan is on (Standard)",
                            "off": f"{control['label']} plan is off (Free)",
                            "unknown": f"whether the {control['label']} plan is on couldn't be read",
                        }[state],
                    },
                })
        return targets, unsettled, notes
    for workspace in evidence.get("workspaces") or []:
        sid = _lower(workspace.get("subscription_id"))
        if sid not in ctx.sub_ids or not workspace.get("id"):
            continue
        routes = [
            part for part in (
                _plural(int(workspace.get("log_sources") or 0), "diagnostic log route") if workspace.get("log_sources") else "",
                _plural(int(workspace.get("linked_sources") or 0), "linked gateway or dependency route") if workspace.get("linked_sources") else "",
                "Application Insights telemetry" if workspace.get("app_insights") else "",
            ) if part
        ]
        state = workspace.get("onboarding") if workspace.get("onboarding") in {"on", "off"} else "unknown"
        targets.append({
            "id": workspace["id"], "name": workspace.get("name") or _last(workspace["id"]),
            "policy_name": _last(workspace["id"]), "target_level": "workspace",
            "type": "Microsoft.OperationalInsights/workspaces", "kind": None, "location": workspace.get("location"),
            "resource_group": workspace.get("resource_group"), "subscription_id": sid, "id_label": "Resource ID",
            "relevance": "Configured destination for " + " and ".join(routes) + "; delivery not established",
            "actual": {
                "state": state, "complete": workspace.get("onboarding_read") == "complete",
                "text": {
                    "on": "Onboarded to Microsoft Sentinel",
                    "off": "Not onboarded to Microsoft Sentinel",
                    "unknown": "whether it's onboarded to Microsoft Sentinel couldn't be read",
                }[state],
            },
        })
    unread = int(evidence.get("diagnostic_settings_unread") or 0)
    if unread:
        notes.append(
            f"diagnostic settings weren't fully read for {_plural(unread, 'AI or linked resource')}, so configured destinations may be missing"
        )
    if evidence.get("discovery_incomplete") or any(ctx.inventory_read(s["id"])[0] != "complete" for s in ctx.subscriptions):
        notes.append("some configured destinations or their links to AI resources couldn't be verified")
    return targets, unsettled, notes


def _subscription_results(resources: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Keep one coverage target per subscription and the individual effects of every selected plan."""
    grouped: dict[str, list[dict[str, Any]]] = {}
    for item in resources:
        grouped.setdefault(item["id"], []).append(item)
    results = []
    for plans in grouped.values():
        if len(plans) == 1:
            results.append(plans[0])
            continue
        first = plans[0]
        same = len({item["label"] for item in plans}) == 1
        target = {
            **{key: first[key] for key in ("id", "name", "id_label", "subscription_id", "type", "target_level")},
            "result": first["result"] if same else "PARTIAL", "effect": first["effect"] if same else None,
            "plans": plans, "actual": {"text": "; ".join(p["actual"]["text"] for p in plans)},
            "notes": [first["relevance"], *(p["actual"]["text"] for p in plans)],
            **{key: [value for p in plans for value in p[key]] for key in ("reasons", "layers", "blocked", "unverified", "hints")},
        }
        target["label"] = target_label(target)
        results.append(target)
    return results


def _row(ctx, definition_id, check, traces, summary, definitions, matched, any_kept, unreadable, states_read, states_returned, enable_read=None):
    readable = [trace for trace in traces if trace.get("semantics") != "unreadable"]
    guid = _last(definition_id)
    name = (
        summary.get("display_name")
        or next((trace.get("definition_display_name") for trace in readable if trace.get("definition_display_name")), None)
        or (check or {}).get("name")
        or guid
    )
    version = summary.get("version") or next((t.get("definition_version") for t in readable if t.get("definition_version")), None)
    enable = _enablement_spec(check, summary, traces)
    control = ENABLEMENT_CONTROLS[enable["control"]] if enable else None
    if enable:
        # An enablement check is about the subscription or workspace itself, never the AI resources inside it.
        target_types = [SUBSCRIPTION_TYPE if enable["level"] == "subscription" else WORKSPACE_TYPE]
        basis = enable["basis"]
        unverified_types = {}
        services = [control["service"]]
    else:
        target_types, basis = _row_types(check, summary, traces)
        unverified_types = _unverified_types(check, basis, version, ctx.full)
        services = sorted(
            {_service_of_type(item) for item in target_types if _service_of_type(item)},
            key=list(POLICY_SERVICES).index,
        ) or list((check or {}).get("services") or [])
    rule_if = summary.get("rule_if") if ctx.full else None
    policy_type = summary.get("policy_type") or ("BuiltIn" if check else None)
    # Model parameters mean something only for the built-in definition itself; a custom definition that reuses its
    # GUID under another scope is judged by its own rule.
    canonical = definition_id == "/providers/microsoft.authorization/policydefinitions/" + guid
    model_sem = MODEL_SEMANTICS.get(guid) if canonical and _lower(policy_type) in {"", "builtin"} else None
    guardrail = (
        (check or {}).get("guardrail")
        or (control or {}).get("guardrail")
        or summary.get("guardrail")
        or next((trace.get("guardrail") for trace in traces if trace.get("guardrail")), "other")
    )
    if enable:
        states_read, states_returned, any_kept = enable_read or ("absent", 0, False)
    noun = ("subscription" if enable["level"] == "subscription" else "workspace") if enable else "resource"
    scope_noun = noun + "s" if enable else "AI resources"
    effects = list((check or {}).get("effects") or summary.get("effect_allowed") or [])
    # The strongest effect is named only from effects this definition, or a resolved assignment of it, actually has;
    # effects of equal rank stay distinct (Audit isn't AuditIfNotExists), and an effect nobody read stays unknown.
    named = [item.lower() for item in effects if EFFECT_RANK.get(item.lower(), -1) >= 2] or [
        value
        for trace in traces
        for value in (_lower(trace.get("effect")), _lower(trace.get("base_effect")))
        if EFFECT_RANK.get(value, -1) >= 2 and value in EFFECT_MEANING
    ]
    best = max((EFFECT_RANK[item] for item in named), default=EFFECT_RANK["audit"])
    best_names = list(dict.fromkeys(item for item in named if EFFECT_RANK[item] == best))
    best_label = " or ".join(EFFECT_LABEL[item] for item in best_names) if best_names else None
    kinds = set() if rule_if is not None else {str(k).lower() for t in traces for k in t.get("target_kinds") or []}

    if readable or summary:
        definition_status = "FOUND"
    else:
        definition_status = ctx.definition_read(definition_id) or ("UNREADABLE" if traces else "NOT_CHECKED")
    definition_note = {
        "FOUND": "Read from Azure" + (f", version {version}" if version else ""),
        "NOT_FOUND": "Azure returned no definition with this ID",
        "UNREADABLE": "The definition read didn't complete",
        "NOT_CHECKED": "This scan didn't read the definition",
    }[definition_status]

    assignments = []
    for trace in traces:
        initiative = definitions.get(_lower(trace.get("initiative_id"))) or {}
        effect, _ = _effect_class(trace, None)
        enroll = _lower(trace.get("enforcement_mode")) == "enroll"
        label = EFFECT_LABEL.get(effect) or (
            f"{trace.get('effect')} in {trace.get('enforcement_mode')} mode (not verified)" if effect.startswith("mode:") else "Not verified"
        )
        if enroll and effect in EFFECT_RANK and effect not in {"disabled", "unrestricted"}:
            label += " on enrolled resources only"
        assignments.append(
            {
                "assignment_id": trace.get("assignment_id"),
                "assignment_name": trace.get("assignment_display_name") or trace.get("assignment_name") or _last(trace.get("assignment_id")),
                "assignment_scope": trace.get("assignment_scope"),
                "scope_name": ctx.scope_name(trace.get("assignment_scope")),
                "read_at": [ctx.scope_name(item) for item in trace.get("observed_at_scopes") or []],
                "via": "Initiative" if trace.get("initiative_id") else "Direct",
                "initiative_id": trace.get("initiative_id"),
                "initiative_name": initiative.get("display_name") or (_last(trace.get("initiative_id")) if trace.get("initiative_id") else None),
                "reference_id": trace.get("policy_definition_reference_id"),
                "effect": trace.get("effect"),
                "effect_class": effect,
                "effect_label": label,
                **({"plans": [ENABLEMENT_CONTROLS[key]["plan"] for key in _selected_controls(trace["enablement"])]}
                   if (trace.get("enablement") or {}).get("level") == "subscription" else {}),
                "enforcement_mode": trace.get("enforcement_mode") or "Default",
                "enrollments": None if not enroll or "enrollments" not in trace else [
                    {
                        "id": item.get("id"),
                        "name": item.get("name") or _last(item.get("id")),
                        "scope_name": ctx.scope_name(item.get("scope")),
                        "selectors": _selector_text(item.get("resource_selectors") or []) or None,
                        "members": item.get("reference_ids") or [],
                        "current": item.get("instance_match"),
                    }
                    for item in trace.get("enrollments") or []
                ],
                "parameters": {key: value for key, value in (trace.get("parameters") or {}).items() if not str(key).startswith("__")},
                "not_scopes": [{"id": item, "name": ctx.scope_name(item)} for item in trace.get("not_scopes") or []],
                "exemptions": [
                    {
                        "id": item.get("id"),
                        "scope": item.get("scope"),
                        "scope_name": ctx.scope_name(item.get("scope")),
                        "category": item.get("category"),
                        "expires_on": item.get("expires_on"),
                        "selectors": _selector_text(item.get("resource_selectors") or []) or None,
                    }
                    for item in _active_exemptions(trace)
                ],
                "resource_selectors": _selector_text(trace.get("resource_selectors") or []) or None,
                "overrides": trace.get("overrides") or [],
                "definition_version": trace.get("definition_version"),
                "limitations": [str(item) for item in trace.get("limitations") or []],
            }
        )
    assignments.sort(key=lambda item: (-EFFECT_RANK.get(item["effect_class"], -1), item["scope_name"]))

    hidden = [item for item in unreadable if not item.get("initiative_id") or _lower(item.get("definition_id")) == definition_id]

    def absent(sid: str, resource_id: str | None, subscription_level: bool = False) -> tuple[bool, str, str]:
        """Whether no assignment reaches a target is proven; a subscription-level target (the subscription itself)
        can't be reached by assignments on its resource groups and resources, so those needn't be listed."""
        if not ctx.full:
            return False, "Not verified: this saved report kept only assignments linked to a scenario finding", "saved"
        if not ctx.assignments_read(sid):
            return False, "Not verified: this report has no completed policy assignment list for this subscription", "assignments"
        if not ctx.assignments_complete(sid, resource_id):
            return False, "Not verified: the policy assignment read for this scope didn't complete", "assignments"
        target = resource_id or "/subscriptions/" + sid
        if any(
            _contains(ctx, item.get("assignment_scope"), target, sid, {_lower(v) for v in item.get("observed_subscription_ids") or []}) is not False
            for item in hidden
        ):
            return False, "Not verified: an assignment here has a definition that couldn't be read", "definition"
        if not ctx.descendants_listed(sid) and not subscription_level:
            if resource_id:
                return False, "Not verified: assignments on resource groups and resources weren't listed", "descendants"
            return True, (
                "No assignment at or above this subscription reaches it; assignments on its resource groups and "
                "resources weren't listed"
            ), "descendants"
        return True, "", ""

    subs = []
    enable_notes: list[str] = []
    if enable:
        # Judged per target: a subscription (the subscription-level resource itself, which a resource group's
        # notScope or exemption doesn't remove) or a workspace, never across a whole subscription's resources.
        eligible, unlisted, enable_notes = _enablement_targets(ctx, enable)
        unread = []
        if enable.get("unrecognized"):
            for item in eligible:
                item["unrecognized"] = (
                    f"Its rule, as read (version {version or 'unknown'}), isn't the {control['label']} check AIxSec "
                    "recognizes, so what it requires isn't assumed"
                )
    else:
        for sub in ctx.subscriptions:
            result = _combine(ctx, traces, "/subscriptions/" + sub["id"], sub["id"], None, rule_if, model_sem, absent(sub["id"], None), target_types)
            subs.append({"id": sub["id"], "name": sub["name"], **result})
        eligible, unread = _targets(ctx, target_types, rule_if, kinds)
        unlisted = [
            {"id": sub["id"], "name": sub["name"], "state": state, "detail": detail}
            for sub in ctx.subscriptions
            for state, detail in [ctx.inventory_read(sub["id"])]
            if ctx.full and state != "complete"
        ]
    resources = []
    unresolved_bindings = [
        binding for binding in (ctx.enablement or {}).get("unverified_bindings") or []
        if binding["definition_id"] == definition_id and _lower(binding.get("effect")) != "disabled"
    ] if enable else []
    for item in eligible:
        sid = item["subscription_id"]
        reason = unverified_types.get(_inventory_type(str(item.get("type") or ""))) or item.pop("unrecognized", None)
        subscription_level = _lower(item.get("type")) == SUBSCRIPTION_TYPE
        applicable = traces
        if enable and (enable["control"] == "defender-plans" or enable.get("parameterized")):
            applicable = [t for t in traces if t.get("enablement") and item["control"] in _selected_controls(t["enablement"])]
            # A different plan selected on another subscription isn't a mandate here.
            if not any(_contains(ctx, t.get("assignment_scope"), item["id"], sid, set(t.get("observed_subscription_ids") or []))
                       is not False or _within(t.get("assignment_scope"), item["id"]) for t in applicable):
                continue
        result = _combine(
            ctx, applicable, item["id"], sid, item, rule_if, model_sem,
            absent(sid, None if subscription_level else item["id"], subscription_level), target_types,
        )
        if any(
            _contains(ctx, binding.get("assignment_scope"), item["id"], sid, set(binding.get("observed_subscription_ids") or []))
            is not False for binding in unresolved_bindings
        ):
            limit = "Another assignment or member has an unresolved plan or deployment binding at this scope"
            if result["result"] == "APPLIED":
                result["unverified"].append(limit)
                result["at_least"] = True
            else:
                reason = limit
        if reason and result["result"] == "NOT_APPLIED":
            # No assignment reaches it either way; only whether the policy would select this type at all is open.
            result = {**result, "applicability": "potential", "reasons": [f"{result['reasons'][0]}; whether it would apply is open: {reason[0].lower()}{reason[1:]}"]}
        elif reason:
            result = {
                "result": "UNVERIFIED",
                "effect": None,
                "reasons": [reason],
                "notes": [],
                "layers": [],
                "blocked": [],
                "unverified": [reason],
                "hints": ["rule" if ctx.full else "saved"],
            }
        if enable:
            # Why it's a target and its actual state, beside how the policy reaches it.
            actual = item["actual"]["text"]
            result = {**result, "notes": [item["relevance"], actual[:1].upper() + actual[1:], *result["notes"]]}
        resources.append({**item, **result})
    # Azure Policy keeps a compliance result only for resources a rule applies to, so a Compliant or NonCompliant
    # result from the same assignment and initiative member that decides a resource proves the rule applies there.
    evaluated = {
        (_lower(record.get("resource_id")), _lower(record.get("assignment_id")), _lower(record.get("reference_id")))
        for record in matched
        if record.get("state") in {"Compliant", "NonCompliant"}
    }
    for item in resources:
        if item["result"] != "APPLIED" or item.get("applicability") != "potential":
            continue
        deciding = [layer for layer in item["layers"] if layer["whole"] and _rank(layer) == _rank(item)]
        if any((_lower(item["id"]), _lower(layer["assignment_id"]), _lower(layer.get("reference_id"))) in evaluated for layer in deciding):
            item["applicability"] = "proven"
            item["notes"] = [*item["notes"], "Azure Policy holds a compliance result for it from this assignment, so its rule applies here"]
    for item in subs + resources:
        item["label"] = target_label(item)

    if enable:
        # Records for subscriptions or workspaces the check isn't about (no AI resources, no AI logs) stay as evidence
        # but don't count toward its compliance.
        # Don't let an evaluated sibling member or a different target substitute for the record's own assignment.
        allowed = {
            (_lower(item["id"]), _lower(layer.get("assignment_id")), _lower(layer.get("reference_id")))
            for item in resources for layer in item["layers"] if layer.get("effect") != "disabled"
        }
        outside_records, counted = [], []
        for record in matched:
            key = (_lower(record.get("resource_id")), _lower(record.get("assignment_id")), _lower(record.get("reference_id")))
            (counted if key in allowed and not record.get("members") else outside_records).append(record)
        matched = counted
    else:
        outside_records = []
    if traces:
        assigned_status = "ASSIGNED"
    elif enable:
        assigned_status = (
            "NOT_ASSIGNED"
            if ctx.enablement is not None
            and all(absent(sub["id"], None, True)[0] for sub in ctx.subscriptions)
            and all(item["result"] == "NOT_APPLIED" for item in resources)
            else "NOT_VERIFIED"
        )
    elif (
        subs
        and all(s["result"] == "NOT_APPLIED" for s in subs)
        and all(r["result"] == "NOT_APPLIED" for r in resources)
        # Targets this report couldn't list are known unassigned only where every assignment below the subscription was listed.
        and all(absent(item["subscription_id"], item["id"])[0] for item in unread)
        and all(ctx.descendants_listed(item["id"]) for item in unlisted)
    ):
        assigned_status = "NOT_ASSIGNED"
    else:
        assigned_status = "NOT_VERIFIED"
    initiative_count = len({_lower(t.get("initiative_id")) for t in traces if t.get("initiative_id")})
    if traces:
        assigned_note = _plural(len({_lower(t.get("assignment_id")) for t in traces}), "assignment") + (
            f" through {_plural(initiative_count, 'initiative')}" if initiative_count else ""
        )
    elif assigned_status == "NOT_ASSIGNED":
        assigned_note = "No assignment reaches any assessed scope"
    elif enable and ctx.full and ctx.enablement is None:
        assigned_note = (
            "Not verified: this report was saved before AIxSec checked the Defender for Cloud plan and Microsoft "
            "Sentinel onboarding policies"
        )
    elif enable:
        assigned_note = next(
            (item["reasons"][0] for item in resources if item.get("reasons")),
            next((reason for sub in ctx.subscriptions for ok, reason, _ in [absent(sub["id"], None, True)] if not ok), "Not verified"),
        )
    else:
        assigned_note = next((s["reasons"][0] for s in subs if s.get("reasons")), "Not verified")

    counts: dict[str, int] = {}
    for record in matched:
        counts[record["state"]] = counts.get(record["state"], 0) + 1
    if matched and states_read == "complete":
        state_status, state_note = "kept", None
    elif matched or states_read == "partial":
        state_status, state_note = "partial", (
            f"This report has no record that the compliance read completed, so records for other {noun}s may be missing"
            if states_read == "absent"
            else f"The compliance read didn't complete, so records for other {noun}s may be missing"
            if matched
            else "The compliance read didn't complete, so no record here doesn't show compliance"
        )
    elif states_read != "complete":
        state_status, state_note = "not-read", (
            f"The compliance read for these {scope_noun} failed" if states_read == "failed"
            else "Compliance records for subscription and workspace policies weren't read for this report" if enable
            else "Compliance records weren't read for this report"
        )
    elif states_returned and not any_kept:
        state_status, state_note = "not-kept", f"Not kept in this report ({states_returned} compliance records were returned by this read)"
    elif traces:
        absence = "No matching" if outside_records else "Azure Policy returned no"
        state_status = "none"
        state_note = f"{absence} compliance record for {'these ' + scope_noun if enable else scope_noun} from these assignments; that doesn't show whether they apply"
    else:
        state_status, state_note = "none", "No compliance record: nothing evaluates this policy without an assignment"
    if outside_records:
        state_note = ((state_note + ". ") if state_note else "") + (
            f"Not counted: {_plural(len(outside_records), 'record')} without a verified matching target and active assignment"
        )
    noncompliant = [record for record in matched if record["state"] == "NonCompliant"]
    compliant = [record for record in matched if record["state"] == "Compliant"]

    targets = subs + resources
    results = {item["result"] for item in targets}
    meets = [item for item in targets if item["result"] == "APPLIED" and _rank(item) >= best]
    labels = {target_label(item) for item in targets}
    if definition_status == "NOT_FOUND":
        band, outcome = "INFORMATION", "Definition not found"
    elif not targets:
        band, outcome = "INFORMATION", (
            "No subscriptions assessed" if not enable or not ctx.subscriptions
            else "Not verified" if ctx.enablement is None
            else "No plan selected for the assessed AI subscriptions" if eligible
            else "No subscription in scope holds AI resources" if enable["level"] == "subscription" and not unlisted
            else "Whether a subscription holds AI resources isn't known" if enable["level"] == "subscription"
            else "Workspace discovery incomplete" if enable_notes else "No assessed workspace configured as an AI log destination"
        )
    elif results == {"APPLIED"} and len(labels) == 1:
        effect = targets[0]["effect"]
        potential = any(item.get("applicability") == "potential" for item in targets)
        none_now = ctx.full and bool(target_types) and not resources and not unread and not unlisted
        if effect == "unrestricted":
            outcome = "Assigned everywhere, restricts nothing"
        elif potential:
            # Reach is proven; where the rule applies depends on conditions only Azure evaluates.
            outcome = f"{EFFECT_LABEL.get(effect, effect)} reaches all of scope; applies only where its conditions match"
        elif enable:
            outcome = f"{target_label(targets[0])} on assessed {scope_noun}"
            if effect == "deployifnotexists":
                outcome += "; deployment success not verified"
        else:
            outcome = f"{target_label(targets[0])} everywhere in scope"
        if none_now:
            outcome += "; no matching resources now"
        # A definition that can only report is configured only when its compliance results are known to be clean.
        reports_only = best < EFFECT_RANK["modify"]
        band = (
            "CONFIGURED"
            if len(meets) == len(targets) and not noncompliant and not unread and not unlisted and not potential
            and best_label and (not reports_only or state_status == "kept")
            and (not enable or (not enable_notes and state_status == "kept" and all(
                not t["unverified"] and t["actual"]["state"] == "on" and t["actual"]["complete"] and _matching_layers(t, compliant)
                for t in targets
            )))
            else "VERIFY_DECIDE"
        )
    elif results == {"NOT_APPLIED"}:
        band, outcome = "VERIFY_DECIDE", "Not assigned" if not traces else "Not applied in scope"
    elif results == {"UNVERIFIED"}:
        band, outcome = "GET_EVIDENCE", "Not verified"
    else:
        band = "GET_EVIDENCE" if "UNVERIFIED" in results and not meets else "VERIFY_DECIDE"
        outcome = " · ".join(dict.fromkeys(entry["label"] for entry in _tally(targets)))
    missing, action = _guidance(
        ctx, name, guardrail, subs, resources, unread, best, best_label, definition_status, noncompliant, traces, target_types,
        state_status, unlisted, noun=noun, enable=enable, notes=enable_notes,
    )
    where = (
        "Azure portal › Policy › Assignments › " + ", ".join(sorted({a["assignment_name"] for a in assignments}))
        if assignments
        else f"Azure portal › Policy › Definitions › search “{name}”"
    )
    verify = (
        f"Azure portal › Policy › Compliance › {name}: check the latest evaluation for the assessed {noun}s "
        "against each assignment and the current settings. Re-evaluate after any approved changes."
    ) if enable else (
        f"Azure portal › Policy › Compliance › {name}: confirm the subscriptions and resources named under What's missing, "
        f"then run AIxSec again; each should show "
        + (best_label or "the effect your baseline requires")
        + "."
    )
    coverage_resources = _subscription_results(resources) if enable and enable["control"] == "defender-plans" else resources
    row = {
        "key": _row_key(definition_id),
        "name": name,
        "definition_id": definition_id,
        "catalog": bool(check),
        "legacy": bool((check or {}).get("legacy")),
        "source": (
            "Custom"
            if str(policy_type or "").lower() == "custom"
            or (not check and not definition_id.startswith("/providers/microsoft.authorization/"))
            else "Built-in"
        ),
        "services": [POLICY_SERVICES.get(item, item) for item in services],
        "service_keys": list(services),
        "services_basis": basis,
        "target_types": target_types,
        "guardrail": guardrail,
        "guardrail_label": POLICY_GUARDRAILS.get(guardrail, guardrail),
        "guardrail_basis": "catalog" if check else (traces[0].get("guardrail_basis") if traces else "unknown"),
        "requirement": (_enablement_requirement(enable) if enable else None) or (check or {}).get("requirement")
        or "Defined by this policy's rule; review the rule for its exact condition.",
        "effects_allowed": effects,
        "strongest_effect": best_label or "Not known: the definition's effect wasn't read",
        "version": version,
        "reference": (check or {}).get("reference") or (
            REFERENCES["defender_policy" if enable["control"] != "sentinel" else "sentinel_onboarding"] if enable else None
        ),
        "enablement": {
            "control": enable["control"], "label": control["label"], "plan": enable.get("plan"), "level": enable["level"],
            "mechanism": enable["mechanism"], "extra": list(enable.get("extra") or []), "basis": enable["basis"],
            **({"controls": enable["controls"]} if enable.get("controls") else {}),
        } if enable else None,
        "target_noun": noun + "s" if enable else None,
        "definition_status": definition_status,
        "definition_note": definition_note,
        "assigned_status": assigned_status,
        "assigned_note": assigned_note,
        "assignments": assignments,
        "coverage": {
            "subscriptions": subs,
            "resources": coverage_resources,
            "unread_accounts": unread,
            "unlisted_subscriptions": unlisted,
            "tally": {"subscriptions": _tally(subs), "resources": _tally(coverage_resources)},
            "resource_types_in_inventory": bool(eligible),
            "rule_evaluated": rule_if is not None,
        },
        "states": {"status": state_status, "note": state_note, "counts": counts, "records": matched, "records_not_counted": outside_records},
        "family": GUARDRAIL_FAMILY.get(guardrail, "other"),
        "family_label": POLICY_FAMILIES[GUARDRAIL_FAMILY.get(guardrail, "other")],
        "gap": _policy_gap(
            ctx,
            guardrail=guardrail,
            requirement=(check or {}).get("requirement") or (_enablement_requirement(enable) if enable else ""),
            effects_allowed=effects,
            traces=traces,
            assignments=assignments,
            subs=subs,
            resources=resources,
            unread=unread,
            unlisted=unlisted,
            matched=matched,
            state_status=state_status,
            target_types=target_types,
            assigned_status=assigned_status,
            definition_status=definition_status,
            enable=enable,
            enable_notes=enable_notes,
        ),
        "band": band,
        "outcome": outcome,
        "missing": missing,
        "action": action,
        "why": ENABLEMENT_WHY[enable["control"]] if enable else WHY.get(guardrail, WHY["other"]),
        "who": WHO,
        "where": where,
        "verify": verify,
    }
    if enable and row["gap"]["items"]:
        row["action"] = [_line(text) for text in dict.fromkeys(item["action"] for item in row["gap"]["items"])]
        row["missing"] = [_line(item["text"]) for item in row["gap"]["items"]] + [_line(note) for note in row["gap"]["uncertain"]]
    elif enable and band != "CONFIGURED" and assigned_status == "ASSIGNED":
        row["missing"] = [line for line in missing if line.get("label") != "No gap"]
        if state_note:
            row["missing"].append(_line(state_note, "Compliance"))
        row["action"] = [_line("Compare the assignment, its latest compliance details and the current settings. An effect is not proof of deployment or compliance.")]
    return row


def _policy_gap(
    ctx: _Context,
    *,
    guardrail: str,
    requirement: str,
    effects_allowed: list[str],
    traces: list[dict[str, Any]],
    assignments: list[dict[str, Any]],
    subs: list[dict[str, Any]],
    resources: list[dict[str, Any]],
    unread: list[dict[str, Any]],
    unlisted: list[dict[str, Any]],
    matched: list[dict[str, Any]],
    state_status: str,
    target_types: list[str],
    assigned_status: str,
    definition_status: str,
    enable: dict[str, Any] | None = None,
    enable_notes: list[str] | tuple[str, ...] = (),
) -> dict[str, Any]:
    """The gap an assigned policy has from its own point of view, and, separately, the resources it impacts.

    A gap is shown by evidence, never inferred from silence:
    - enforcement: where it applies, it's Disabled, in DoNotEnforce mode, not enrolled, restricts nothing, or only
      reports although the definition offers Deny for a preventive control;
    - coverage: a subscription, or an area carved out of one by a notScope, waiver or selector, that no assignment
      reaches, after every overlapping assignment is combined;
    - compliance: resources Azure Policy reports non-compliant.
    Reads that didn't settle, conditions a rule may leave out, an Audit-only definition and unassigned alternatives
    aren't gaps. Impact is separate: a gap can exist with no resource affected by it today, and a resource counts as
    impacted only when it's reported non-compliant or the policy doesn't cover it.

    An enablement check (a Defender plan, Sentinel onboarding) is judged per target instead: each subscription that
    holds AI resources, or each workspace configured for their logs, is covered, weakly enforced or not; a subscription or
    workspace the check isn't about is never a gap, and one whose relevance couldn't be read stays unconfirmed.
    """
    if assigned_status != "ASSIGNED" or definition_status == "NOT_FOUND":
        status = "NOT_ASSIGNED" if assigned_status == "NOT_ASSIGNED" else "NOT_VERIFIED"
        return {"status": status, "kinds": [], "label": None, "items": [], "uncertain": [], "impact": None}
    allowed = {str(item).lower() for item in effects_allowed}
    preventive = guardrail in PREVENTIVE_GUARDRAILS and "deny" in allowed
    by_ref = {(_lower(item["assignment_id"]), _lower(item.get("reference_id"))): item for item in assignments}
    by_id: dict[str, dict[str, Any]] = {}
    for item in assignments:
        by_id.setdefault(_lower(item["assignment_id"]), item)
    trace_by = {(_lower(t.get("assignment_id")), _lower(t.get("policy_definition_reference_id"))): t for t in traces}

    def key_of(entry: dict[str, Any]) -> tuple[str, str]:
        return _lower(entry.get("assignment_id")), _lower(entry.get("reference_id"))

    def assignment_of(entry: dict[str, Any]) -> dict[str, Any]:
        return by_ref.get(key_of(entry)) or by_id.get(key_of(entry)[0]) or {}

    def named(entry: dict[str, Any]) -> str:
        item = assignment_of(entry)
        return f"“{item['assignment_name']}” at {item['scope_name']}" if item else entry["by"]

    def change(entry: dict[str, Any], value: str) -> str:
        """How to give this policy an effect through the assignment that applies it: the initiative parameter that
        feeds a member, the assignment's own effect parameter, or else a policyEffect override on the assignment."""
        item = assignment_of(entry)
        trace = trace_by.get(key_of(entry)) or {}
        override = f"Add a policyEffect override with value {value} to {named(entry)}"
        if item.get("via") == "Initiative":
            initiative = f"initiative “{item.get('initiative_name')}”"
            if "initiative_effect_parameter_name" not in trace:
                return f"Set this policy’s effect in {initiative}, assigned as {named(entry)}, to {value}, through its initiative parameter or a policyEffect override"
            feed = trace["initiative_effect_parameter_name"]
            if feed:
                return f"Set the parameter {feed} of {initiative} (this policy’s effect), assigned as {named(entry)}, to {value}"
            member = entry.get("reference_id") or item.get("reference_id")
            return (
                override + (f" for member {member} (a policyDefinitionReferenceId selector)" if member else "")
                + f"; this member doesn’t take its effect from a parameter of {initiative}"
            )
        parameter = trace.get("effect_parameter_name")
        if parameter:
            return f"In {named(entry)}, set the parameter {parameter} (this policy’s effect) to {value}"
        return override + "; the definition doesn’t take its effect from a parameter"

    def raw_label(entry: dict[str, Any]) -> str:
        raw = _lower((trace_by.get(key_of(entry)) or {}).get("effect"))
        return EFFECT_LABEL.get(raw, "effect")

    def weakness(effects: list[dict[str, Any]]) -> str | None:
        effect = effects[0]["effect"]
        if effect in {"disabled", "unrestricted"}:
            return effect
        if effect in {"donotenforce", "unenrolled"}:
            raw = _lower((trace_by.get(key_of(effects[0])) or {}).get("effect"))
            # Not applying a report-only effect still reports, so it's a gap only for an effect that acts or a
            # preventive control that should.
            return effect if EFFECT_RANK.get(raw, -1) >= EFFECT_RANK["modify"] or preventive else None
        if preventive and EFFECT_RANK.get(effect, -1) < EFFECT_RANK["modify"]:
            return "report-only"
        return None

    found: dict[tuple[Any, ...], dict[str, Any]] = {}
    uncertain: list[str] = []

    def add(kind: str, code: str, sub: dict[str, Any], **detail: Any) -> None:
        entry = detail.get("entry") or {}
        key = (kind, code, detail.get("area"), detail.get("reason"), detail.get("carved_by"), *key_of(entry), entry.get("effect"))
        gap = found.setdefault(key, {"kind": kind, "code": code, "subs": [], **detail})
        gap["subs"].append(sub)

    def layered(item: dict[str, Any]) -> list[dict[str, Any]]:
        return [
            {"effect": layer["effect"], "by": layer["by"], "assignment_id": layer.get("assignment_id"), "reference_id": layer.get("reference_id")}
            for layer in item.get("layers") or []
            if layer.get("effect")
        ]

    def resource_gaps(sub: dict[str, Any]) -> None:
        """Where a subscription as a whole isn't settled, a resource's own settled result can still show a gap, named
        for that resource only (its compliance stays its own matter)."""
        for item in resources:
            if _lower(item.get("subscription_id")) != _lower(sub["id"]) or item.get("unverified") or item.get("applicability") == "potential":
                continue
            result, blocked = item["result"], item.get("blocked") or []
            if result in {"EXCLUDED", "EXEMPT", "OUT_OF_ROLLOUT", "NOT_APPLIED"}:
                if any(_lower(b.get("category")) == "mitigated" for b in blocked if b["reach"] == "exempt") or any(b["reach"] == "rule-out" for b in blocked):
                    continue
                add("coverage", result.lower(), sub, area=item["name"], reason="; ".join(item.get("reasons") or []), blocked=blocked)
            elif result == "APPLIED":
                effects = layered(item)
                code = weakness(effects) if effects else None
                if code:
                    add("enforcement", code, sub, area=item["name"], entry=effects[0], others=effects[1:])

    level = (enable or {}).get("level")
    for item in resources if level else []:
        sid = item["subscription_id"]
        sub = {"id": sid, "name": ctx.sub_names.get(sid, sid)}
        area = f"workspace {item['name']}" if level == "workspace" else (
            ENABLEMENT_CONTROLS[item["control"]]["label"] if enable["control"] == "defender-plans" else None
        )
        who = f"{area} in {sub['name']}" if area else item["name"]
        result, blocked = item["result"], item.get("blocked") or []
        if result == "UNVERIFIED":
            uncertain.append(f"{who}: " + "; ".join(item.get("reasons") or ["not verified"]))
            continue
        if result == "RULE_OUT":
            continue
        if result in {"NOT_APPLIED", "EXCLUDED", "EXEMPT", "OUT_OF_ROLLOUT"}:
            if any(_lower(b.get("category")) == "mitigated" for b in blocked if b["reach"] == "exempt"):
                continue
            if item.get("applicability") == "potential" or (result != "NOT_APPLIED" and any(b["reach"] == "rule-out" for b in blocked)):
                uncertain.append(f"{who}: " + "; ".join(item.get("reasons") or []))
                continue
            add("coverage", result.lower(), sub, area=area, reason="; ".join(item.get("reasons") or []), blocked=blocked)
            continue
        effects = layered(item)
        code = weakness(effects) if effects else None
        if not code:
            continue
        if item.get("applicability") == "potential":
            uncertain.append(f"{who}: {EFFECT_LABEL.get(effects[0]['effect'], effects[0]['effect'])} reaches it, but whether its rule's conditions select it isn't known")
            continue
        if item.get("unverified") and _rank(effects[0]) < EFFECT_RANK["deny"]:
            # Another assignment whose reach or effect isn't settled could apply something stronger here.
            uncertain.append(f"{who}: " + "; ".join(item["unverified"]))
            continue
        add("enforcement", code, sub, area=area, entry=effects[0], others=effects[1:])
    if level == "subscription":
        uncertain += [
            f"{item['name']}: whether it holds AI resources isn't known; the AI resource inventory read {item['detail']}"
            for item in unlisted
        ]
    if level:
        uncertain += [str(item)[0].upper() + str(item)[1:] for item in enable_notes]
    for sub in [] if level else subs:
        result = sub["result"]
        before = len(found)
        if result == "UNVERIFIED":
            uncertain.append(f"{sub['name']}: " + "; ".join(sub.get("reasons") or ["not verified"]))
            resource_gaps(sub)
            continue
        if result == "RULE_OUT":
            continue
        blocked = sub.get("blocked") or []
        if result in {"NOT_APPLIED", "EXCLUDED", "EXEMPT", "OUT_OF_ROLLOUT"}:
            if any(_lower(item.get("category")) == "mitigated" for item in blocked if item["reach"] == "exempt" and not item.get("part")):
                continue
            if result != "NOT_APPLIED" and any(item["reach"] == "rule-out" for item in blocked):
                uncertain.append(f"{sub['name']}: " + "; ".join(sub.get("reasons") or []))
                continue
            add("coverage", result.lower(), sub, reason="; ".join(sub.get("reasons") or []), blocked=blocked)
            continue
        unsettled = bool(sub.get("unverified"))
        doubt = False
        for region in sub.get("regions") or []:
            if region["kind"] == "exemption" and _lower(region.get("category")) == "mitigated":
                continue
            if region.get("unsettled"):
                uncertain.append(f"{sub['name']}: whether {region['area']} is covered can't be told from its resource selectors")
                doubt = True
                continue
            if not region["effects"]:
                if unsettled:
                    uncertain.append(f"{sub['name']}: whether {region['area']} is covered isn't settled; " + "; ".join(sub["unverified"]))
                    doubt = True
                    continue
                add("coverage", region["kind"], sub, area=region["area"], carved_by=region.get("carved_by"))
                continue
            code = weakness(region["effects"])
            if not code:
                continue
            if unsettled and _rank(region["effects"][0]) < EFFECT_RANK["deny"]:
                # Another assignment whose reach or effect isn't settled could apply something stronger here.
                uncertain.append(f"{sub['name']}: " + "; ".join(sub["unverified"]))
                doubt = True
                continue
            add("enforcement", code, sub, area=region["area"], entry=region["effects"][0], others=region["effects"][1:])
        if doubt and len(found) == before:
            resource_gaps(sub)

    all_subs = [sub["name"] for sub in subs]

    def where(items: list[dict[str, Any]]) -> str:
        names = list(dict.fromkeys(item["name"] for item in items))
        if len(names) > 1 and len(names) == len(all_subs):
            return "in both assessed subscriptions" if len(names) == 2 else f"in all {len(names)} assessed subscriptions"
        return "in " + _names(names, limit=6)

    configured = max(
        (item["effect_class"] for item in assignments if EFFECT_RANK.get(item["effect_class"], -1) >= EFFECT_RANK["manual"]),
        key=lambda effect: EFFECT_RANK[effect],
        default=None,
    )
    configured_label = EFFECT_LABEL[configured] if configured else "an evaluating effect"
    evaluating = sorted((item for item in allowed if EFFECT_RANK.get(item, -1) >= EFFECT_RANK["audit"]), key=lambda item: EFFECT_RANK[item])
    scopes = _names(sorted({item["scope_name"] for item in assignments}))
    items: list[dict[str, Any]] = []
    for gap in found.values():
        code, entry, area, at = gap["code"], gap.get("entry") or {}, gap.get("area"), where(gap["subs"])
        place = f"for {area} {at}" if area else at
        if gap["kind"] == "enforcement":
            label = EFFECT_LABEL.get(entry["effect"], entry["effect"])
            also = "; " + "; ".join(f"{EFFECT_LABEL.get(o['effect'], o['effect'])} via {o['by']}" for o in gap.get("others") or []) if gap.get("others") else ""
            if code == "report-only":
                text = f"Report-only {place}: {label} via {entry['by']} flags non-compliance without blocking it; the definition also offers Deny{also}."
                action = (
                    change(entry, "Deny") + ". Deny blocks new non-compliant creates and updates; it doesn't change "
                    "existing resources, so correct any listed as impacted too."
                )
                closed = f"Closed when this policy shows Deny {place}."
            elif code == "disabled":
                text = f"Disabled {place} via {entry['by']}: the rule isn't evaluated, so nothing is reported or enforced{also}."
                target = "Deny" if preventive else EFFECT_LABEL[evaluating[0]] if evaluating else "an evaluating effect"
                stronger = [EFFECT_LABEL[item] for item in evaluating if EFFECT_RANK[item] > EFFECT_RANK.get(target.lower(), 99)]
                action = change(entry, target) + (f" (or {' or '.join(stronger)} to enforce it)" if stronger else "") + ", so it's evaluated."
                closed = f"Closed when it shows {target} or stronger instead of Disabled {place}."
            elif code == "donotenforce":
                text = f"Not enforced {place}: {named(entry)} is in DoNotEnforce mode, so it evaluates compliance but doesn't apply its {raw_label(entry)}{also}."
                action = f"Set the enforcement mode of {named(entry)} to Default once its impact on existing workloads is reviewed."
                closed = f"Closed when {named(entry)} is in Default enforcement mode."
            elif code == "unenrolled":
                text = f"Not enforced {place}: {named(entry)} is in Enroll mode and these aren't enrolled, so its {raw_label(entry)} isn't applied{also}."
                action = f"Enroll them in {named(entry)}, or set its enforcement mode to Default once its impact is reviewed."
                closed = "Closed when they're enrolled or the assignment is in Default enforcement mode."
            else:
                text = f"Restricts nothing {place}: {named(entry)} applies {raw_label(entry)}, but its parameters allow everything{also}."
                action = f"Set the parameters of {named(entry)} that list what's allowed; as assigned they allow everything."
                closed = "Closed when its parameters restrict what this policy governs."
        else:
            carved_by = gap.get("carved_by")
            closed = f"Closed when this policy shows {configured_label} {place}."
            if code == "not_applied":
                text = f"Not applied {place}: {gap['reason']}."
                action = f"Assign this policy at {_names([s['name'] for s in gap['subs']], limit=6)} or a management group above, or widen an existing assignment (now at {scopes}) to include it."
                closed = f"Closed when this policy shows {configured_label} {place}."
            elif code == "excluded":
                text = f"Excluded {place}: {gap['reason']}."
                action = "If the exclusion isn't justified, remove it from the assignment's notScopes; otherwise cover it with another assignment."
                closed = f"Closed when this policy shows {configured_label} {place}."
            elif code == "exempt":
                exemptions = [item for item in gap.get("blocked") or [] if item["reach"] == "exempt"]
                expires = sorted({item["expires_on"] for item in exemptions if item.get("expires_on")})
                text = f"Exempt {place}: {gap['reason']}."
                action = (
                    "Review the exemption" + ("s" if len(exemptions) > 1 else "") + ": correct the resources and delete it"
                    + (f", or let it expire ({_names(expires)})" if expires else "") + "."
                )
                closed = f"Closed when no exemption remains and this policy shows {configured_label} {place}."
            elif code == "out_of_rollout":
                text = f"Outside the resource selectors {place}: {gap['reason']}."
                action = "Widen the assignment's resource selectors, or add an assignment for what they leave out."
            elif code == "notscope":
                text = f"Not covered {place}: {carved_by} excludes it and no other assignment reaches it."
                action = f"Remove it from the notScopes of {carved_by}, or cover it with another assignment."
            elif code == "exemption":
                text = f"Not covered {place}: it's exempt from {carved_by} and no other assignment reaches it."
                action = "Review the exemption: correct the resources it covers and delete it, or let it expire."
                closed = f"Closed when no exemption remains and this policy shows {configured_label} {place}."
            elif code == "selectors":
                text = f"Not covered {place}: {carved_by} reaches only the resources its selectors match, and no other assignment reaches the rest."
                action = f"Widen the resource selectors of {carved_by}, or add an assignment for the resources they leave out."
            else:
                text = f"Not covered {place}: only assignments on narrower scopes apply here."
                action = f"Assign this policy at {_names([s['name'] for s in gap['subs']], limit=6)}, or add assignments for the scopes left out."
        if enable and "deployifnotexists" in allowed:
            action += " " + _deployment_review(enable)
        items.append({
            "kind": gap["kind"], "code": code, "text": text, "action": action, "closed_when": closed,
            "subscriptions": [{"id": s["id"], "name": s["name"]} for s in gap["subs"]],
            "area": area,
            "assignment": named(entry) if entry else None,
            "effect": EFFECT_LABEL.get(entry.get("effect") or "", None) if entry else None,
        })

    noncompliant: dict[str, list[dict[str, Any]]] = {}
    for record in matched:
        if record.get("state") == "NonCompliant":
            noncompliant.setdefault(_lower(record.get("resource_id")), []).append(record)
    if noncompliant:
        effects_present = {item.get("effect") for item in subs + resources if item["result"] in {"APPLIED", "PARTIAL"}}
        fixers = effects_present & {"modify", "deployifnotexists"}
        records = sum(len(items_) for items_ in noncompliant.values())
        rule = requirement if requirement else "Meet this policy's rule; open the definition for its exact condition."
        noun = {"subscription": "subscription", "workspace": "workspace"}.get(level or "", "resource")
        items.append({
            "kind": "compliance", "code": "noncompliant",
            "text": (
                f"Azure Policy reports {_plural(len(noncompliant), noun)} non-compliant"
                + (f" ({_plural(records, 'record')})" if records != len(noncompliant) else "") + "."
                + (f" Its rule also requires {'; '.join(enable['extra'])}, so a non-compliant result doesn't by itself show the "
                   + ("plan is off." if level == "subscription" else "workspace isn't onboarded.") if (enable or {}).get("extra") else "")
            ),
            "action": (
                _enablement_fix(enable, resources, [r for group in noncompliant.values() for r in group]) if enable
                else f"Run a remediation task for the non-compliant {noun}s; Modify and DeployIfNotExists don't change existing resources on their own."
                if fixers
                else f"Correct the non-compliant {noun}s. The rule: {rule}"
                + (" Deny blocks only new creates and updates, so existing resources stay as they are until changed." if "deny" in effects_present else "")
            ),
            "closed_when": "Closed when Azure Policy shows them Compliant.",
            "subscriptions": [], "area": None, "assignment": None, "effect": None,
        })
    order = list(GAP_KINDS)
    items.sort(key=lambda item: order.index(item["kind"]))
    kinds = list(dict.fromkeys(item["kind"] for item in items))
    if not items:
        return {
            "status": "UNCERTAIN" if uncertain else "NONE", "kinds": [], "label": None, "items": [],
            "uncertain": list(dict.fromkeys(uncertain)), "impact": None,
        }
    label = " & ".join(GAP_KINDS[kind] for kind in kinds) + (" gap" if len(kinds) == 1 else " gaps")
    return {
        "status": "GAP",
        "kinds": kinds,
        "label": label[0] + label[1:].lower(),
        "items": items,
        "uncertain": list(dict.fromkeys(uncertain)),
        "impact": _gap_impact(
            ctx, resources, unread, unlisted, noncompliant,
            [record for record in matched if record.get("state") == "Compliant"],
            state_status, target_types, enable=enable, enable_notes=enable_notes,
        ),
    }


def _gap_impact(
    ctx: _Context,
    resources: list[dict[str, Any]],
    unread: list[dict[str, Any]],
    unlisted: list[dict[str, Any]],
    noncompliant: dict[str, list[dict[str, Any]]],
    compliant: list[dict[str, Any]],
    state_status: str,
    target_types: list[str],
    enable: dict[str, Any] | None = None,
    enable_notes: list[str] | tuple[str, ...] = (),
) -> dict[str, Any]:
    """Which resources a policy's gap impacts: reported non-compliant, or not covered by it. Never zero by default.

    A resource that's compliant, or that the rule doesn't select, isn't impacted. One that's covered but has no
    compliance result, isn't evaluated, or couldn't be checked stays unknown, and so does anything a read missed.

    For an enablement check, the subscription's plan or the workspace's onboarding as actually read decides what a
    missing or Disabled policy leaves exposed: already on isn't impacted, off is, and unread stays unknown.
    """
    sub_names = {sub["id"]: sub["name"] for sub in ctx.subscriptions}
    affected: dict[str, dict[str, Any]] = {}
    unknown: list[dict[str, Any]] = []
    clean = {"compliant": 0, "rule": 0, "mitigated": 0, "already": 0}
    level = (enable or {}).get("level")
    noun = level or "resource"
    extra = list((enable or {}).get("extra") or [])

    def by_state(item: dict[str, Any], reason: str) -> None:
        """A target the policy doesn't evaluate or cover: impacted only when its actual state is shown off."""
        actual = item.get("actual") or {}
        if actual.get("state") == "on" and actual.get("complete") and not extra:
            clean["already"] += 1
        elif actual.get("state") == "off":
            target = entry(item["id"], item["name"], item.get("type"), item["subscription_id"], item.get("resource_group"))
            target["reasons"].append({"kind": "not-covered", "text": f"{reason}; {actual['text']}"})
        else:
            limit = "; other policy requirements not verified" if extra else "; read incomplete" if not actual.get("complete") else ""
            unknown.append({"name": item["name"], "reason": f"{reason[:1].lower()}{reason[1:]}; {actual.get('text') or 'its actual state is unknown'}{limit}"})

    def entry(resource_id: str, name: str, resource_type: Any, sid: str, group: Any) -> dict[str, Any]:
        return affected.setdefault(_lower(resource_id), {
            "id": resource_id, "name": name, "type": resource_type, "subscription": sub_names.get(sid, sid),
            "resource_group": group, "reasons": [],
        })

    by_id = {_lower(item["id"]): item for item in resources}
    compliant_ids = {_lower(record["resource_id"]) for record in compliant}
    for resource_id, records in noncompliant.items():
        item = by_id.get(resource_id) or {}
        target = entry(
            item.get("id") or records[0].get("resource_id"), item.get("name") or records[0].get("resource_name") or _last(resource_id),
            item.get("type") or records[0].get("resource_type"), item.get("subscription_id") or _sub_of(resource_id),
            item.get("resource_group") or records[0].get("resource_group"),
        )
        text = "Non-compliant" + (f" ({_plural(len(records), 'record')})" if len(records) > 1 else "")
        if level:
            times = sorted({str(r["timestamp"]) for r in records if r.get("timestamp")})
            text = "Azure Policy: " + text + (" at " + ", ".join(times) if times else " (evaluation time not recorded)")
            observed = [r["actual"] for r in resources if _matching_layers(r, records)]
            if observed:
                text += ". Current read: " + "; ".join(actual["text"] for actual in observed)
            if extra or any(actual["state"] == "on" for actual in observed):
                text += ". The evaluation may predate changes"
                if extra:
                    text += f" or concern other requirements ({'; '.join(extra)}); the failed condition isn't established"
        target["reasons"].append({"kind": "noncompliant", "text": text})
    for item in resources:
        resource_id = _lower(item["id"])
        if level and _matching_layers(item, noncompliant.get(resource_id, [])):
            continue
        result = item["result"]
        reasons = item.get("reasons") or []
        mitigated = any(_lower(b.get("category")) == "mitigated" for b in item.get("blocked") or [] if b["reach"] == "exempt")
        if result == "RULE_OUT":
            clean["rule"] += resource_id not in noncompliant
        elif result == "EXEMPT" and mitigated:
            clean["mitigated"] += resource_id not in noncompliant
        elif level and (
            result in {"EXCLUDED", "EXEMPT", "OUT_OF_ROLLOUT"} or (result == "NOT_APPLIED" and item.get("applicability") != "potential")
        ):
            by_state(item, f"{RESULT_LABEL[result]}: " + "; ".join(reasons))
        elif level and result in {"APPLIED", "PARTIAL"} and item.get("effect") == "disabled":
            by_state(item, "Not evaluated: the assignment is Disabled")
        elif result in {"EXCLUDED", "EXEMPT", "OUT_OF_ROLLOUT"} or (result == "NOT_APPLIED" and item.get("applicability") != "potential"):
            target = entry(item["id"], item["name"], item.get("type"), item["subscription_id"], item.get("resource_group"))
            target["reasons"].append({"kind": "not-covered", "text": f"{RESULT_LABEL[result]}: " + "; ".join(reasons)})
        elif not level and resource_id in noncompliant:
            continue
        elif result in {"APPLIED", "PARTIAL"} and item.get("effect") == "disabled":
            unknown.append({"name": item["name"], "reason": "not evaluated: the assignment is Disabled"})
        elif result in {"APPLIED", "PARTIAL"} and item.get("effect") == "unrestricted":
            unknown.append({"name": item["name"], "reason": "not checked: its rule restricts nothing"})
        elif result in {"APPLIED", "PARTIAL"}:
            if level and (item.get("actual") or {}).get("state") == "off":
                target = entry(item["id"], item["name"], item.get("type"), item["subscription_id"], item.get("resource_group"))
                note = "the Compliant result may predate a change" if _matching_layers(item, compliant) else "no matching compliance result"
                target["reasons"].append({"kind": "actual", "text": f"{item['actual']['text']}; {note}"})
            elif level:
                by_state(item, "Current impact")
            elif resource_id in compliant_ids:
                clean["compliant"] += 1
            else:
                unknown.append({
                    "name": item["name"],
                    "reason": "no compliance result" + (" (the compliance read didn't complete)" if state_status in {"partial", "not-read", "not-kept"} else ""),
                })
        else:
            unknown.append({"name": item["name"], "reason": "; ".join(reasons) or RESULT_LABEL.get(result, result)})
    gaps = [f"{item['name']}: {item['reason']}" for item in unknown]
    gaps += [
        f"whether {item['name']} holds AI resources isn't known: the AI resource inventory read {item['detail']}"
        if level
        else f"the AI resource inventory read for {item['name']} {item['detail']}"
        for item in unlisted
    ]
    gaps += list(enable_notes)
    gaps += [f"the model deployment read for {item['name']} {item['detail']}" for item in unread]
    if DEPLOYMENT_TYPE in target_types and not ctx.full:
        gaps.append("model deployments weren't kept in this saved report")
    if not target_types:
        gaps.append("which resource types its rule selects isn't known")
    listed = sorted(affected.values(), key=lambda item: (item["subscription"] or "", item["name"]))
    if listed:
        status, label = "affected", _plural(len(listed), f"impacted {noun}")
    elif not gaps:
        status, label = "none", f"No impacted {noun}s"
    else:
        status, label = "unknown", "Impact not fully known"
    parts = [
        f"{count} {text}"
        for count, text in (
            (clean["compliant"], "compliant"),
            (clean["rule"], "not selected by its rule"),
            (clean["mitigated"], "exempt as mitigated"),
            (clean["already"], "already " + ("onboarded" if level == "workspace" else "with the plan on")),
        )
        if count
    ]
    if status == "none":
        note = (
            "Not impacted: " + ", ".join(parts) + "."
            if parts
            else "No assessed subscription holds AI resources." if level == "subscription"
            else "No assessed workspace configured as an AI log destination." if level == "workspace"
            else "No resources of the types it targets are in the assessed subscriptions."
        )
    elif status == "unknown":
        note = ("Not impacted: " + ", ".join(parts) + ". " if parts else "") + f"No {noun} is shown to be impacted, but not every {noun} could be checked."
    else:
        note = ("Not impacted: " + ", ".join(parts) + ". ") if parts else ""
        note += f"Some {noun}s couldn't be checked." if gaps else ""
    return {"status": status, "label": label, "resources": listed, "unknown": gaps, "note": note.strip() or None}


def _target_gap(item: dict[str, Any], best: int) -> str | None:
    result = item["result"]
    if result == "APPLIED":
        effect = item["effect"]
        if effect == "unrestricted":
            return f"Assigned via {item['by']}, but {item.get('note') or EFFECT_MEANING['unrestricted']}"
        open_question = "; not verified: " + "; ".join(item["unverified"]) if item.get("at_least") and item.get("unverified") else ""
        if EFFECT_RANK.get(effect, -1) >= best:
            return None
        return f"{target_label(item)} via {item['by']}: {EFFECT_MEANING[effect]}{open_question}"
    return "; ".join(item.get("reasons") or [RESULT_LABEL.get(result, result)])


def _guidance(ctx, name, guardrail, subs, resources, unread, best, best_known, definition_status, noncompliant, traces, target_types, state_status, unlisted=(), noun="resource", enable=None, notes=()):
    missing: list[dict[str, str]] = []
    action: list[dict[str, str]] = []
    best_label = best_known or "the effect your baseline requires"
    if definition_status == "NOT_FOUND":
        missing.append(_line("This built-in definition ID doesn't exist in this cloud.", "Definition"))
        action.append(_line("Use the equivalent definition available in this cloud before relying on this check."))
        return missing, action
    groups: dict[tuple[str, str], list[dict[str, Any]]] = {}
    for kind, item in [("subscription", s) for s in subs] + [("resource", r) for r in resources]:
        text = _target_gap(item, best)
        if text:
            groups.setdefault((kind, text), []).append(item)
    for (kind, text), items in groups.items():
        names = [item["name"] for item in items]
        if len(items) == 1:
            ident = "/subscriptions/" + items[0]["id"] if kind == "subscription" else items[0]["id"]
            label = "Subscription ID" if kind == "subscription" else items[0].get("id_label") or "Resource ID"
            missing.append(_line(text + ".", names[0], ident, label))
        else:
            missing.append(_line(text + ".", f"{_plural(len(items), noun if kind == 'resource' else kind)}: {_names(names)}"))
    for item in unlisted:
        missing.append(
            _line(
                f"The AI resource inventory read for this subscription {item['detail']}, so "
                + ("whether it holds AI resources, and needs this plan, isn't known." if enable else "its resources may be missing from this list."),
                item["name"], "/subscriptions/" + item["id"], "Subscription ID",
            )
        )
    for note in notes:
        missing.append(_line(f"{note[:1].upper()}{note[1:]}.", "Discovery"))
    if enable and ctx.enablement is not None and not resources and not unlisted and not notes:
        missing.append(_line(
            "No assessed subscription with AI resources is targeted by this plan selection."
            if enable["level"] == "subscription"
            else "No assessed Log Analytics workspace is a configured AI log destination, so Sentinel onboarding isn't assessed.",
            "Scope",
        ))
    for item in unread:
        missing.append(
            _line(
                f"The model deployment read for this account {item['detail']}, so "
                + ("whether this policy reaches its deployments isn't known." if not item.get("listed") else "only the deployments listed before it stopped are assessed."),
                item["name"], item["id"], "Resource ID",
            )
        )
    if DEPLOYMENT_TYPE in target_types and not ctx.full:
        missing.append(_line("Model deployments weren't kept in this saved report, so they aren't assessed.", "Deployments"))
    if noncompliant:
        missing.append(
            _line(
                f"Azure Policy reports {_plural(len(noncompliant), 'non-compliant record')}: "
                f"{_names([record['resource_name'] for record in noncompliant])}.",
                "Compliance",
            )
        )

    targets = subs + resources
    results = {item["result"] for item in targets}
    effects_present = {item.get("effect") for item in targets if item["result"] in {"APPLIED", "PARTIAL"}}
    if "NOT_APPLIED" in results and not traces:
        action.append(
            _line(
                f"Decide whether your baseline needs “{name}”. If it does, assign it at the management group above your "
                "AI subscriptions" + (f" with effect {best_known}." if best_known else ".")
            )
        )
    elif "NOT_APPLIED" in results:
        action.append(_line("Extend an existing assignment, or add one, so it reaches each target listed as not applied."))
    weaker = sorted(
        {
            item["by"]
            for item in targets
            if item["result"] == "APPLIED"
            and item.get("effect") not in {"unrestricted", "disabled", "donotenforce", "unenrolled"}
            and _rank(item) < best
        }
    ) if best_known else []
    if weaker:
        action.append(_line(f"After reviewing current non-compliant resources, change the effect to {best_label} on {_names(weaker)}."))
    if best_known and best < EFFECT_RANK["modify"] and traces and not noncompliant and state_status != "kept":
        action.append(
            _line(
                f"Open this policy's compliance results in Azure Policy: {best_label} only reports non-compliant "
                "resources, and "
                + (
                    "this report's compliance read didn't complete."
                    if state_status == "partial"
                    else "this report has no compliance records for it."
                )
            )
        )
    if best_known and best < EFFECT_RANK["modify"] and noncompliant:
        action.append(
            _line(
                f"Fix the non-compliant resources listed. This definition can only report ({best_label}); preventing new ones "
                f"needs an enforcing policy for the same requirement (see the other {POLICY_GUARDRAILS.get(guardrail, guardrail)} checks)."
            )
        )
    fixers = {"modify", "deployifnotexists"}
    if noncompliant and (not best_known or best >= EFFECT_RANK["modify"]) and (not effects_present & fixers or effects_present - fixers):
        # Deny, Audit and the rest leave resources that already break the rule as they are; their owners change them.
        names = _names([record["resource_name"] for record in noncompliant])
        action.append(
            _line(
                f"Correct {names}, which Azure Policy reports as non-compliant: Deny blocks only new creates and "
                "updates and Audit only reports, so existing resources stay as they are until their owners change them."
            )
        )
    for effect, text in (
        ("disabled", "Set the effect to {best} on {who}; Disabled means it isn't evaluated."),
        ("donotenforce", "Set the enforcement mode to Default on {who} once its impact is reviewed."),
        ("unenrolled", "Enroll the subscriptions and resources listed in {who}, or set its enforcement mode to Default, once its impact is reviewed; in Enroll mode it enforces only on enrolled resources."),
        ("unrestricted", "Set the model restriction parameters on {who}; as assigned it allows every model."),
    ):
        who = sorted({item["by"] for item in targets if item.get("effect") == effect and item["result"] in {"APPLIED", "PARTIAL"}})
        if who:
            action.append(_line(text.format(best=best_label, who=_names(who))))
    if results & {"EXCLUDED", "EXEMPT", "PARTIAL", "OUT_OF_ROLLOUT", "RULE_OUT"} or any(entry.get("part") for item in targets for entry in item.get("blocked") or []):
        action.append(
            _line(
                "Review each exclusion, exemption, selector and partial scope listed; remove those no longer justified, "
                "or cover the gap with another assignment."
            )
        )
    hints = sorted({hint for item in targets for hint in item.get("hints") or [] if item["result"] in {"UNVERIFIED", "PARTIAL"}})
    # A refused read needs access; one that stopped or wasn't recorded needs another run.
    if any(item.get("state") == "denied" for item in unread):
        hints.append("deployments")
    if any(item.get("state") != "denied" for item in unread):
        hints.append("deployments-retry")
    if any(item["state"] == "denied" for item in unlisted):
        hints.append("inventory")
    if any(item["state"] != "denied" for item in unlisted):
        hints.append("inventory-retry")
    for hint in hints:
        if hint in HINT_ACTION:
            action.append(_line(HINT_ACTION[hint]))
    if noncompliant and effects_present & {"modify", "deployifnotexists"}:
        action.append(
            _line(
                f"Run a remediation task for the {_plural(len(noncompliant), 'non-compliant record')}; Modify and "
                "DeployIfNotExists don't change existing resources on their own."
            )
        )
    potential = [item for item in targets if item["result"] == "APPLIED" and item.get("applicability") == "potential"]
    # An assignment that reaches a target isn't proof the rule applies there: these depend on conditions Azure decides.
    none_now = ctx.full and bool(target_types) and not resources and not unread and not unlisted
    if potential:
        missing.append(
            _line(
                "Where it applies isn't verified: its rule selects only resources that meet conditions this scan "
                f"couldn't evaluate, in {_names([item['name'] for item in potential])}"
                + ("; none of the resources it selects are in scope now." if none_now else "."),
                "Applicability",
            )
        )
        action.append(
            _line(
                "Confirm that the rule's conditions, with the assignment's parameters, select the resources you intend, "
                "then check which resources Azure Policy › Compliance shows it evaluating."
            )
        )
    if not missing:
        label = next((target_label(item) for item in subs if item.get("effect")), best_label)
        scope = " and ".join(
            part
            for part in (
                _plural(len(subs), "subscription") if subs else "",
                _plural(len(resources), noun) if resources else "",
            )
            if part
        )
        missing.append(
            _line(
                f"None: {label} applies to {'all ' if len(subs) + len(resources) > 1 else ''}{scope} in scope"
                + ("; none of the resources it selects are in scope now, so no resource result confirms it." if none_now else "."),
                "No gap",
            )
        )
    if not action:
        action.append(_line("Keep the assignments as they are and recheck after policy changes."))
    seen: set[str] = set()
    unique = []
    for line in action:
        if line["text"] not in seen:
            seen.add(line["text"])
            unique.append(line)
    return missing, unique


def policy_register_rows_csv(register: dict[str, Any]) -> list[dict[str, Any]]:
    rows = []
    for row in register.get("rows") or []:
        coverage = row.get("coverage") or {}
        plans = (row.get("enablement") or {}).get("level") == "subscription"
        targets = coverage.get("resources") or []
        subscriptions = targets if plans else coverage.get("subscriptions") or []
        gap = row.get("gap") or {}
        impact = gap.get("impact")
        rows.append(
            {
                "policy": row.get("name"),
                "definition_id": row.get("definition_id"),
                "source": row.get("source"),
                "services": "; ".join(row.get("services") or []),
                "guardrail": row.get("guardrail_label"),
                "family": row.get("family_label"),
                "definition": row.get("definition_status"),
                "assigned": row.get("assigned_status"),
                "assignments": "; ".join(
                    f"{item['assignment_name']} at {item['scope_name']} ({item['effect_label']}, {item['enforcement_mode']})"
                    for item in row.get("assignments") or []
                ),
                "subscriptions": "; ".join(f"{item['name']}: {target_label(item)}" for item in subscriptions),
                "resources": "" if plans else "; ".join(f"{item['name']}: {target_label(item)}" for item in targets),
                # Defender plan and Sentinel checks: each subscription's plan or workspace's onboarding as read.
                "actual_state": "; ".join(
                    f"{item['name']}: {item['actual']['text']}" for item in coverage.get("resources") or [] if item.get("actual")
                ),
                "compliance": "; ".join(
                    [f"{key} {value}" for key, value in row["states"]["counts"].items()]
                    + ([row["states"]["note"]] if row["states"]["note"] else [])
                ),
                "outcome": row.get("outcome"),
                "gap": gap.get("label") or {
                    "NONE": "No confirmed gap",
                    "UNCERTAIN": "Not confirmed: " + "; ".join(gap.get("uncertain") or []),
                    "NOT_ASSIGNED": "Not assigned",
                    "NOT_VERIFIED": "Assignment not verified",
                }.get(gap.get("status"), ""),
                "gap_details": " | ".join(item["text"] for item in gap.get("items") or []),
                "impact": (
                    impact["label"]
                    + (": " + "; ".join(f"{item['name']} ({', '.join(r['text'] for r in item['reasons'])})" for item in impact["resources"]) if impact["resources"] else "")
                    + (" | Not checked: " + "; ".join(impact["unknown"]) if impact["unknown"] else "")
                ) if impact else "",
                "fix": " | ".join(dict.fromkeys(item["action"] for item in gap.get("items") or [])),
                "whats_missing": " | ".join(
                    (line.get("label") + ": " if line.get("label") else "") + line.get("text", "") for line in row.get("missing") or []
                ),
                "next_action": " | ".join(line.get("text", "") for line in row.get("action") or []),
                "finding_ids": "; ".join(row.get("finding_ids") or []),
            }
        )
    return rows
