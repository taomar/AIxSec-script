"""Resource types and direct dependencies used by collection and policy evidence."""

from typing import Any

from .scope import evidence_subscription_scope


AI_PRIMARY_TYPES = {
    "microsoft.cognitiveservices/accounts",
    "microsoft.cognitiveservices/accounts/projects",
    "microsoft.search/searchservices",
    "microsoft.machinelearningservices/workspaces",
    "microsoft.machinelearningservices/workspaces/computes",
    "microsoft.machinelearningservices/workspaces/onlineendpoints",
    "microsoft.machinelearningservices/workspaces/batchendpoints",
}

AI_GATEWAY_TYPES = {"microsoft.apimanagement/service"}


# These checks derive their work lists from inventory. A successful parent
# read says nothing about the children whose scope could not be discovered.
INVENTORY_DEPENDENCIES = {
    "AI Resource Inventory": {
        "Inventory": "network configuration, private links, service endpoints, projects, model deployments and RAI policies",
        "RBAC and PIM": "resource role assignments and privileged access schedules",
        "Hosted AI applications": "application connections and scoped identity roles for undiscovered AI resources",
        "Azure Policy": "AI resource-group assignments, exemptions and resource impact",
        "Monitoring": "resource diagnostic settings, categories and linked destinations",
        "Defender for Cloud": "AI applicability, assessment links and correlated risks",
        "Microsoft Sentinel": "workspace discovery, onboarding, tables, exports and ingestion for AI routes",
    },
    "Resource Group Inventory": {
        "Inventory": "resource-group discovery",
        "RBAC and PIM": "resource-group role assignments, schedules and PIM policies",
    },
    "Foundry Projects": {
        "Inventory": "project discovery under the affected accounts",
        "RBAC and PIM": "project assignments and privileged access schedules",
        "Hosted AI applications": "application connections and scoped identity roles for undiscovered projects",
        "Monitoring": "project diagnostic settings, categories and linked destinations",
        "Microsoft Sentinel": "workspace discovery and ingestion for project routes",
    },
    "AI Dependency Inventory": {
        "Inventory": "linked resource discovery and vault configuration",
        "RBAC and PIM": "linked dependency role assignments and privileged access schedules",
        "Monitoring": "linked dependency diagnostic settings and categories",
        "Microsoft Sentinel": "workspace discovery and ingestion for linked dependencies",
    },
}


def incomplete_inventory(data: dict[str, Any]) -> dict[str, list[str]]:
    """Explicit incomplete reads, by subscription. Older fixtures may have no source manifest."""
    ids = [s["subscriptionId"] for s in data.get("subscriptions") or [] if s.get("subscriptionId")]
    failed: dict[str, set[str]] = {}
    for field in ("sources", "coverage_gaps"):
        for item in data.get(field) or []:
            component = item.get("component")
            if component not in INVENTORY_DEPENDENCIES or (field == "sources" and item.get("complete") is True):
                continue
            matches, _ = evidence_subscription_scope(item, ids)
            for sid in matches:
                failed.setdefault(sid.lower(), set()).add(component)
    return {sid: sorted(names) for sid, names in failed.items()}


def apply_inventory_limits(rows: list[dict[str, Any]], failed: dict[str, list[str]]) -> None:
    """Propagate skipped scope, without counting the same failed read again."""
    for row in rows:
        sid = str(row.get("subscription_id") or "").lower()
        graph = not sid and row.get("control") == "Microsoft Graph"
        components = sorted({name for names in failed.values() for name in names}) if graph else failed.get(sid, [])
        for component in components:
            checks = (
                "group membership, owners, registration and sign-ins for undiscovered privileged identities"
                if graph else INVENTORY_DEPENDENCIES[component].get(row.get("control"))
            )
            if not checks:
                continue
            reason = f"{component} incomplete. Not checked for undiscovered scopes: {checks}."
            row.setdefault("inventory_limits", {})[component] = checks
            reasons = row.setdefault("reasons", [])
            if reason not in reasons:
                reasons.append(reason)
            if row.get("control") != "Inventory" or row.get("state") == "ASSESSED":
                row["state"] = "PARTIAL" if row.get("successful_source_count") else "UNASSESSED"


def is_model_account(resource: dict[str, Any]) -> bool:
    """Accounts for which AIxSec reads model deployments and RAI policies."""
    return (
        str(resource.get("type", "")).lower() == "microsoft.cognitiveservices/accounts"
        and str(resource.get("kind", "")).lower() in {"openai", "aiservices"}
    )


def linked_dependency_ids(snapshot: dict[str, Any]) -> set[str]:
    dependency_ids = {
        str(item["id"]).lower(): str(item["id"])
        for item in snapshot.get("dependencies") or [] if item.get("id")
    }
    linked = set()
    for resource in snapshot.get("resources") or []:
        if str(resource.get("type", "")).lower() not in AI_PRIMARY_TYPES:
            continue
        properties = resource.get("properties") or {}
        for key in ("storageAccount", "keyVault", "containerRegistry", "applicationInsights"):
            value = properties.get(key)
            if isinstance(value, str) and value.lower() in dependency_ids:
                linked.add(dependency_ids[value.lower()])
    return linked
