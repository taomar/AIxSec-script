"""Resource types and direct dependencies used by collection and policy evidence."""

from typing import Any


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
